"use client";

import { LoaderCircle, Sparkles } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";
import {
  requestRemediationSummary,
  requestRunRemediationSummaries,
} from "@/app/(shell)/assessments/[id]/actions";
import { buttonStyles } from "@/components/common/button-styles";
import { SUMMARY_STATUS_LABELS, type SummaryStatus } from "@/lib/llm/model";

export type SummaryView = {
  status: SummaryStatus;
  summary: string | null;
  error: string | null;
  model: string | null;
  completedAt: string | null;
};

function Spinner() {
  return (
    <LoaderCircle
      aria-hidden="true"
      className="size-4 motion-safe:animate-spin"
    />
  );
}

/** 취약 항목의 LLM 맞춤 조치 권고. 연동이 꺼져 있으면 이미 만든 요약만 보여 준다. */
export function RemediationSummary({
  runId,
  itemId,
  view,
  canRequest,
}: {
  runId: string;
  itemId: string;
  view: SummaryView | null;
  canRequest: boolean;
}) {
  const router = useRouter();
  const [message, setMessage] = useState<{ ok: boolean; text: string }>();
  const [pending, start] = useTransition();
  const busy = view?.status === "queued" || view?.status === "generating";

  const request = () =>
    start(async () => {
      const result = await requestRemediationSummary(runId, itemId);
      setMessage({ ok: result.ok, text: result.message });
      if (result.ok) router.refresh();
    });

  if (!view && !canRequest) return null;
  return (
    <section
      aria-label="맞춤 조치 권고"
      className="flex flex-col gap-2 rounded-md border border-border p-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-1 font-medium">
          <Sparkles aria-hidden="true" className="size-4 text-primary" />
          맞춤 조치 권고 (LLM)
          {view && (
            <span className="text-caption font-normal text-muted-foreground">
              · {SUMMARY_STATUS_LABELS[view.status]}
            </span>
          )}
        </h3>
        {canRequest && (
          <button
            type="button"
            className={buttonStyles.secondary}
            onClick={request}
            disabled={pending || busy}
          >
            {(pending || busy) && <Spinner />}
            {view?.status === "completed" || view?.status === "failed"
              ? "다시 생성"
              : busy
                ? "생성 중…"
                : "생성"}
          </button>
        )}
      </div>
      {view?.status === "completed" && view.summary ? (
        <>
          <p className="whitespace-pre-line text-body">{view.summary}</p>
          <p className="text-caption text-muted-foreground">
            자산 환경에 맞춰 LLM 이 만든 권고입니다. 표준 조치 방법을 대체하지
            않으며 적용 전 검토해 주세요.
            {view.model && ` (모델 ${view.model})`}
          </p>
        </>
      ) : view?.status === "failed" ? (
        <p className="text-body text-status-danger">
          {view.error ?? "생성에 실패했습니다."}
        </p>
      ) : busy ? (
        <p className="text-body text-muted-foreground">
          워커가 만드는 중입니다. 잠시 뒤 새로고침해 주세요.
        </p>
      ) : (
        <p className="text-body text-muted-foreground">
          자산의 운영체제·버전·운영 환경에 맞춘 조치 절차를 만듭니다. 판정과
          위험 점수는 바뀌지 않습니다.
        </p>
      )}
      {message && (
        <p
          role="status"
          aria-live="polite"
          className={`text-caption ${message.ok ? "text-status-safe" : "text-status-danger"}`}
        >
          {message.text}
        </p>
      )}
    </section>
  );
}

/** 차수의 취약 항목 전체 일괄 요청(위험 점수 높은 순, 하루 한도까지). */
export function SummaryBulkRequest({ runId }: { runId: string }) {
  const router = useRouter();
  const [message, setMessage] = useState<{ ok: boolean; text: string }>();
  const [pending, start] = useTransition();
  const run = (regenerate: boolean) =>
    start(async () => {
      const result = await requestRunRemediationSummaries(runId, regenerate);
      setMessage({ ok: result.ok, text: result.message });
      if (result.ok) router.refresh();
    });
  return (
    <div className="flex flex-col gap-1">
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          className={buttonStyles.secondary}
          onClick={() => run(false)}
          disabled={pending}
        >
          {pending ? (
            <Spinner />
          ) : (
            <Sparkles aria-hidden="true" className="size-4" />
          )}
          취약 항목 조치 요약 일괄 생성
        </button>
        <button
          type="button"
          className={buttonStyles.secondary}
          onClick={() => run(true)}
          disabled={pending}
        >
          완료된 것까지 다시 생성
        </button>
      </div>
      {message && (
        <p
          role="status"
          aria-live="polite"
          className={`text-caption ${message.ok ? "text-status-safe" : "text-status-danger"}`}
        >
          {message.text}
        </p>
      )}
    </div>
  );
}
