"use client";

import { LoaderCircle } from "lucide-react";
import { startTransition, useActionState, useId } from "react";
import {
  type RiskState,
  cancelRisk,
  decideRisk,
  requestRisk,
} from "@/app/(shell)/remediation/risk-actions";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { RISK_REQUEST_STATUS_LABELS } from "@/lib/remediation/model";

export type RiskRequestView = {
  id: string;
  status: string;
  reason: string;
  control: string;
  expiresOn: string;
  requester: string;
  requestedAt: string;
  decider: string | null;
  decidedAt: string | null;
  decisionNote: string | null;
  selfApproved: boolean;
  canDecide: boolean;
  canCancel: boolean;
  selfDecisionNote: string | null; // 단독 소유자 본인 승인 안내
};

const idle: RiskState = { status: "idle", message: "" };

function Status({ state }: { state: RiskState }) {
  return (
    <p
      role="status"
      aria-live="polite"
      className={`text-body ${state.status === "error" ? "text-status-danger" : "text-status-safe"}`}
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

function RequestSummary({ r }: { r: RiskRequestView }) {
  return (
    <dl className="grid grid-cols-[6rem_1fr] gap-x-3 gap-y-1 text-body">
      <dt className="text-muted-foreground">수용 사유</dt>
      <dd className="whitespace-pre-wrap">{r.reason}</dd>
      <dt className="text-muted-foreground">보완 통제</dt>
      <dd className="whitespace-pre-wrap">{r.control}</dd>
      <dt className="text-muted-foreground">만료일</dt>
      <dd>{r.expiresOn}</dd>
      <dt className="text-muted-foreground">요청</dt>
      <dd>
        {r.requester} · {r.requestedAt}
      </dd>
      {r.decider && (
        <>
          <dt className="text-muted-foreground">
            {RISK_REQUEST_STATUS_LABELS[r.status] ?? r.status}
          </dt>
          <dd>
            {r.decider} · {r.decidedAt}
            {r.selfApproved && " (단독 소유자 본인 승인)"}
            {r.decisionNote && ` · ${r.decisionNote}`}
          </dd>
        </>
      )}
    </dl>
  );
}

function DecideForm({ r }: { r: RiskRequestView }) {
  const [state, action, pending] = useActionState(decideRisk, idle);
  const id = useId();
  return (
    <form
      aria-label="위험 수용 승인·반려"
      className="flex flex-col gap-2"
      onSubmit={(event) => {
        event.preventDefault();
        const native = event.nativeEvent;
        const submitter =
          native instanceof SubmitEvent ? native.submitter : null;
        const data = new FormData(event.currentTarget, submitter);
        startTransition(() => action(data));
      }}
    >
      <input type="hidden" name="requestId" value={r.id} />
      <label htmlFor={id} className={labelStyles}>
        의견 (반려 시 5자 이상 필수)
      </label>
      <input id={id} name="note" maxLength={500} className={inputStyles} />
      {r.selfDecisionNote && (
        <p className="text-caption text-status-warning">{r.selfDecisionNote}</p>
      )}
      <div className="flex flex-wrap gap-2">
        <button
          type="submit"
          name="decision"
          value="approve"
          className={buttonStyles.primary}
          disabled={pending}
        >
          <Spinner show={pending} />
          승인
        </button>
        <button
          type="submit"
          name="decision"
          value="reject"
          className={buttonStyles.secondary}
          disabled={pending}
        >
          반려
        </button>
      </div>
      <Status state={state} />
    </form>
  );
}

function CancelForm({ requestId }: { requestId: string }) {
  const [state, action, pending] = useActionState(cancelRisk, idle);
  return (
    <form action={action} className="flex flex-col gap-1">
      <input type="hidden" name="requestId" value={requestId} />
      <button
        type="submit"
        className={`${buttonStyles.secondary} self-start`}
        disabled={pending}
      >
        요청 취소
      </button>
      <Status state={state} />
    </form>
  );
}

function RequestForm({
  taskId,
  maxDate,
  minDate,
  maxMonths,
}: {
  taskId: string;
  maxDate: string;
  minDate: string;
  maxMonths: number;
}) {
  const [state, action, pending] = useActionState(requestRisk, idle);
  const ids = { reason: useId(), control: useId(), expires: useId() };
  return (
    <form
      aria-label="위험 수용 요청"
      className="flex flex-col gap-2"
      // 오류가 나도 입력값이 지워지지 않게 직접 제출
      onSubmit={(event) => {
        event.preventDefault();
        const data = new FormData(event.currentTarget);
        startTransition(() => action(data));
      }}
    >
      <input type="hidden" name="taskId" value={taskId} />
      <label htmlFor={ids.reason} className={labelStyles}>
        수용 사유 (10자 이상)
      </label>
      <textarea
        id={ids.reason}
        name="reason"
        rows={2}
        minLength={10}
        maxLength={1000}
        required
        placeholder="예: 레거시 장비로 패치가 불가하며 2027년 1분기 교체 예정"
        className={`${inputStyles} py-2`}
      />
      <label htmlFor={ids.control} className={labelStyles}>
        보완 통제 (10자 이상)
      </label>
      <textarea
        id={ids.control}
        name="control"
        rows={2}
        minLength={10}
        maxLength={1000}
        required
        placeholder="예: 방화벽으로 관리망에서만 접근 허용, 접근 기록 주간 검토"
        className={`${inputStyles} py-2`}
      />
      <label htmlFor={ids.expires} className={labelStyles}>
        만료일 (이 과제는 최대 {maxMonths}개월, {maxDate}까지)
      </label>
      <input
        id={ids.expires}
        name="expiresOn"
        type="date"
        min={minDate}
        max={maxDate}
        defaultValue={maxDate}
        required
        className={inputStyles}
      />
      <p className="text-caption text-muted-foreground">
        소유자가 승인하면 &lsquo;위험 수용&rsquo;이 되고, 만료 14일 전에 알림을
        보낸 뒤 만료일에 자동으로 미조치로 돌아갑니다.
      </p>
      <button
        type="submit"
        className={`${buttonStyles.primary} self-start`}
        disabled={pending}
      >
        <Spinner show={pending} />
        승인 요청
      </button>
      <Status state={state} />
    </form>
  );
}

/** 위험 수용: 현재 수용·대기 중 요청·요청 양식·지난 요청 */
export function RiskPanel({
  taskId,
  taskStatus,
  requests,
  canRequest,
  maxDate,
  minDate,
  maxMonths,
}: {
  taskId: string;
  taskStatus: string;
  requests: RiskRequestView[];
  canRequest: boolean;
  maxDate: string;
  minDate: string;
  maxMonths: number;
}) {
  const pending = requests.find((r) => r.status === "pending");
  const current =
    taskStatus === "risk_accepted"
      ? requests.find((r) => r.status === "approved")
      : undefined;
  const past = requests.filter((r) => r !== pending && r !== current);
  const active = ["open", "in_progress", "fixed_pending"].includes(taskStatus);
  return (
    <section aria-label="위험 수용" className="flex flex-col gap-3">
      {current && (
        <div className="flex flex-col gap-2 rounded-md border border-border p-3">
          <p className="font-medium">
            현재 위험 수용 중 (만료 {current.expiresOn})
          </p>
          <RequestSummary r={current} />
        </div>
      )}
      {pending && (
        <div className="flex flex-col gap-2 rounded-md border border-primary p-3">
          <p className="font-medium text-primary">승인 대기 중인 요청</p>
          <RequestSummary r={pending} />
          {pending.canDecide && <DecideForm r={pending} />}
          {pending.canCancel && <CancelForm requestId={pending.id} />}
        </div>
      )}
      {!pending && active && canRequest && (
        <RequestForm
          taskId={taskId}
          maxDate={maxDate}
          minDate={minDate}
          maxMonths={maxMonths}
        />
      )}
      {!pending && !current && !(active && canRequest) && past.length === 0 && (
        <p className="text-body text-muted-foreground">
          위험 수용 요청이 없습니다.
        </p>
      )}
      {past.length > 0 && (
        <details className="text-body">
          <summary className="inline-flex min-h-11 cursor-pointer items-center text-muted-foreground">
            지난 요청 ({past.length})
          </summary>
          <ul className="mt-1 flex flex-col gap-2">
            {past.map((r) => (
              <li key={r.id} className="rounded-md border border-border p-2">
                <p className="text-caption font-medium">
                  {RISK_REQUEST_STATUS_LABELS[r.status] ?? r.status}
                </p>
                <RequestSummary r={r} />
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
