"use client";

import { CircleCheck, Hourglass, LoaderCircle } from "lucide-react";
import { useActionState } from "react";
import {
  completeConsultantReview,
  type ReviewActionState,
} from "@/app/(shell)/assessments/[id]/actions";
import { buttonStyles } from "@/components/common/button-styles";
import { labelStyles } from "@/components/common/form-styles";
import {
  type ConsultantReview,
  REVIEW_STATUS_LABELS,
} from "@/lib/billing/model";
import { formatSeoulDateTime } from "@/lib/format";

const initial: ReviewActionState = {
  status: "idle",
  message: "",
  review: null,
};

/** 하이브리드 요금제 차수의 컨설턴트 최종 리뷰 상태와 완료 처리(소유자·작업자). */
export function ConsultantReviewPanel({
  runId,
  review,
  canComplete,
}: {
  runId: string;
  review: ConsultantReview;
  canComplete: boolean;
}) {
  const [state, action, pending] = useActionState(
    completeConsultantReview,
    initial,
  );
  const current = state.review ?? review;
  if (current.status === "not_required") return null;
  const done = current.status === "completed";
  return (
    <section
      aria-labelledby="consultant-review-heading"
      className={`mb-6 flex flex-col gap-3 rounded-md border p-4 ${done ? "border-status-safe" : "border-status-warning"}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <h2 id="consultant-review-heading" className="text-h3">
          컨설턴트 최종 리뷰
        </h2>
        <span
          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-caption font-medium ${done ? "border-status-safe text-status-safe" : "border-status-warning text-status-warning"}`}
        >
          {done ? (
            <CircleCheck aria-hidden="true" className="size-3.5" />
          ) : (
            <Hourglass aria-hidden="true" className="size-3.5" />
          )}
          {REVIEW_STATUS_LABELS[current.status]}
        </span>
      </div>

      {done ? (
        <dl className="grid gap-1 text-body sm:grid-cols-[auto_1fr] sm:gap-x-4">
          <dt className="text-muted-foreground">리뷰어</dt>
          <dd>{current.reviewerName ?? "-"}</dd>
          <dt className="text-muted-foreground">완료 시각</dt>
          <dd>
            {current.reviewedAt ? formatSeoulDateTime(current.reviewedAt) : "-"}
          </dd>
          {current.reviewNote && (
            <>
              <dt className="text-muted-foreground">리뷰 의견</dt>
              <dd className="whitespace-pre-wrap">{current.reviewNote}</dd>
            </>
          )}
        </dl>
      ) : (
        <p className="text-body text-muted-foreground">
          하이브리드 요금제 차수입니다. 컨설턴트가 자동 판정 결과를 검토하고
          완료 처리해야 보고서를 생성할 수 있습니다.
        </p>
      )}

      {!done && canComplete && (
        <form action={action} className="flex flex-col gap-3">
          <input type="hidden" name="runId" value={runId} />
          <label className="flex flex-col gap-1">
            <span className={labelStyles}>리뷰 의견 (선택, 2000자 이내)</span>
            <textarea
              name="reviewNote"
              maxLength={2000}
              rows={3}
              className="w-full rounded-md border border-muted-foreground bg-background px-3 py-2 text-body text-foreground placeholder:text-muted-foreground"
              placeholder="예: 주요 취약 항목의 판정 근거를 확인했습니다."
            />
          </label>
          <div>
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
              컨설턴트 최종 리뷰 완료 처리
            </button>
          </div>
        </form>
      )}
      <p
        role="status"
        aria-live="polite"
        className={`text-body ${state.status === "error" ? "text-status-danger" : "text-status-safe"}`}
      >
        {state.message}
      </p>
    </section>
  );
}
