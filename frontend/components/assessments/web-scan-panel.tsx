"use client";

import { LoaderCircle, Radar } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useState, useTransition } from "react";
import {
  cancelWebScan,
  requestWebScan,
} from "@/app/(shell)/assessments/web-actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";

export type ScanJobRow = {
  id: string;
  status: string;
  mode: string;
  approvalDocNo: string;
  approverName: string;
  windowLabel: string;
  finishedLabel: string | null;
  error: string | null;
  itemsDrafted: number | null;
  itemsSkippedJudged: number | null;
};

export const SCAN_STATUS_LABELS: Record<string, string> = {
  queued: "대기(허용 시간대에 실행)",
  running: "실행 중",
  succeeded: "완료",
  failed: "실패",
  cancelled: "취소",
  expired: "만료(시간대 안에 실행기가 받지 않음)",
};

/** datetime-local 값(브라우저 현지 시각) */
function localInput(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export const SCAN_MODE_LABELS: Record<string, string> = {
  passive: "관찰",
  active: "능동",
};

type ScanMode = "passive" | "active";

/**
 * 자동 스캔 요청·상태. 서면 승인 문서 번호·승인자·허용 시간대를 남기면 점검용 PC 의 실행기가
 * 시간대 안에 OWASP ZAP 스캔을 돌리고, 결과는 '도구 초안 — 확인 필요'로 채워진다.
 * 관찰: 공격 값 없음. 능동: 테스트 서버만, 한국 시간 야간(22~06시)에만, 속도 제한.
 */
export function WebScanPanel({
  runId,
  jobs,
  editable,
  hasRunner,
  productionTargets = 0,
}: {
  runId: string;
  jobs: ScanJobRow[];
  editable: boolean;
  hasRunner: boolean;
  /** 대상 URL 중 '운영' 자산 수. 1 이상이면 능동 스캔을 고를 수 없다(DB 도 막음). */
  productionTargets?: number;
}) {
  const router = useRouter();
  const id = useId();
  const [doc, setDoc] = useState("");
  const [approver, setApprover] = useState("");
  const [start, setStart] = useState(() => localInput(new Date()));
  const [end, setEnd] = useState(() =>
    localInput(new Date(Date.now() + 3 * 60 * 60 * 1000)),
  );
  const [mode, setMode] = useState<ScanMode>("passive");
  const [testEnv, setTestEnv] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();
  const active = jobs.some(
    (j) => j.status === "queued" || j.status === "running",
  );

  const submit = () =>
    startTransition(async () => {
      setError(null);
      const startDate = new Date(start);
      const endDate = new Date(end);
      if (
        Number.isNaN(startDate.getTime()) ||
        Number.isNaN(endDate.getTime())
      ) {
        setError("허용 시간대를 입력해 주세요.");
        return;
      }
      const result = await requestWebScan({
        runId,
        approvalDocNo: doc,
        approverName: approver,
        windowStart: startDate.toISOString(),
        windowEnd: endDate.toISOString(),
        mode,
        testEnvConfirmed: mode === "active" && testEnv,
      });
      if (!result.ok) {
        setError(result.message);
        return;
      }
      setDoc("");
      setApprover("");
      setTestEnv(false);
      router.refresh();
    });

  const cancel = (jobId: string) => {
    if (!window.confirm("이 스캔을 취소할까요? 실행 중이면 결과를 버립니다."))
      return;
    startTransition(async () => {
      setError(null);
      const result = await cancelWebScan({ runId, jobId });
      if (!result.ok) setError(result.message);
      router.refresh();
    });
  };

  return (
    <details
      className="mb-6 rounded-md border border-border"
      open={active || undefined}
    >
      <summary className="flex min-h-11 cursor-pointer items-center gap-2 px-3 py-2 font-medium">
        <Radar aria-hidden="true" className="size-4" />
        자동 스캔(점검용 PC 실행기)
        {active && (
          <span className="text-caption font-normal text-muted-foreground">
            · 진행 중인 요청 있음
          </span>
        )}
      </summary>
      <div className="flex flex-col gap-3 border-t border-border bg-card p-3 text-body">
        <ul className="list-disc pl-5 text-muted-foreground">
          <li>
            관찰 스캔: 공격 값을 넣지 않고 링크를 따라가며 응답을 분석합니다(GET
            요청만 보내도 일부 페이지는 동작할 수 있으니 로그아웃·삭제 링크가
            없는지 확인하세요).
          </li>
          <li>
            능동 스캔: SQL 인젝션·XSS 등 공격 값을 실제로 보내 반응을 봅니다.
            입력 양식이 전송되어 데이터가 생기거나 바뀔 수 있으므로{" "}
            <strong>테스트 서버</strong>에만 쓰고, 한국 시간
            야간(22:00~06:00)에만 실행되며 요청 속도를 제한합니다.
          </li>
          <li>
            서면 승인 문서의 번호와 승인자를 남겨야 요청할 수 있고, 요청 뒤에는
            바꿀 수 없습니다. 허용 시간대 안에서만 실행합니다.
          </li>
          <li>
            결과는 &lsquo;도구 초안 — 확인 필요&rsquo;로 채워지고, 담당자가
            확인·저장해야 판정이 됩니다. 도구가 찾지 못한 항목은 미점검으로
            남습니다.
          </li>
        </ul>

        {jobs.length > 0 && (
          <ul className="flex flex-col divide-y divide-border rounded-md border border-border bg-background">
            {jobs.map((j) => (
              <li
                key={j.id}
                className="flex flex-wrap items-start gap-x-4 gap-y-1 p-2"
              >
                <div className="min-w-0 flex-1">
                  <p className="font-medium">
                    {SCAN_MODE_LABELS[j.mode] ?? j.mode} 스캔 ·{" "}
                    {SCAN_STATUS_LABELS[j.status] ?? j.status}
                  </p>
                  <p className="break-all text-caption text-muted-foreground">
                    승인 {j.approvalDocNo} · {j.approverName} · {j.windowLabel}
                    {j.finishedLabel && ` · 종료 ${j.finishedLabel}`}
                  </p>
                  {j.status === "succeeded" && (
                    <p className="text-caption">
                      초안 {j.itemsDrafted ?? 0}개 항목
                      {(j.itemsSkippedJudged ?? 0) > 0 &&
                        ` · 이미 판정해 건너뜀 ${j.itemsSkippedJudged}개`}
                    </p>
                  )}
                  {j.error && (
                    <p className="break-all text-caption text-status-danger">
                      {j.error}
                    </p>
                  )}
                </div>
                {editable &&
                  (j.status === "queued" || j.status === "running") && (
                    <button
                      type="button"
                      className={buttonStyles.secondary}
                      disabled={pending}
                      onClick={() => cancel(j.id)}
                    >
                      취소
                    </button>
                  )}
              </li>
            ))}
          </ul>
        )}

        {editable && !active && (
          <form
            className="flex flex-col gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              submit();
            }}
          >
            {!hasRunner && (
              <p className="font-medium">
                등록된 스캔 실행기가 없습니다. 소유자가 설정 &gt; 스캔
                실행기에서 점검용 PC 를 먼저 등록해야 스캔이 실행됩니다.
              </p>
            )}
            <fieldset className="flex flex-col gap-2">
              <legend className={labelStyles}>스캔 방식</legend>
              <label className="flex min-h-11 items-center gap-2">
                <input
                  type="radio"
                  name={`${id}-mode`}
                  className="size-4"
                  checked={mode === "passive"}
                  onChange={() => setMode("passive")}
                />
                관찰 스캔(공격 값 없음, 시간대 안 언제나)
              </label>
              <label className="flex min-h-11 items-center gap-2">
                <input
                  type="radio"
                  name={`${id}-mode`}
                  className="size-4"
                  checked={mode === "active"}
                  disabled={productionTargets > 0}
                  aria-describedby={
                    productionTargets > 0 ? `${id}-prod` : undefined
                  }
                  onChange={() => setMode("active")}
                />
                능동 스캔(테스트 서버, 야간 22:00~06:00, 속도 제한)
              </label>
              {productionTargets > 0 && (
                <p
                  id={`${id}-prod`}
                  className="text-caption text-muted-foreground"
                >
                  대상 URL 중 {productionTargets}개가 <strong>운영</strong>{" "}
                  자산이라 능동 스캔을 요청할 수 없습니다. 테스트 서버라면
                  소유자가 자산 목록에서 &lsquo;테스트&rsquo;로 지정해 주세요.
                </p>
              )}
              {mode === "active" && productionTargets === 0 && (
                <label className="flex items-start gap-2 rounded-md border border-border bg-background p-2">
                  <input
                    type="checkbox"
                    className="mt-1 size-4 shrink-0"
                    checked={testEnv}
                    onChange={(e) => setTestEnv(e.target.checked)}
                  />
                  <span>
                    이 차수의 대상 URL 은 모두 <strong>테스트 서버</strong>이며,
                    서면 승인 문서에 <strong>능동(공격) 점검</strong>이 포함되어
                    있음을 확인합니다. 이 확인은 요청 기록에 남고 바꿀 수
                    없습니다.
                  </span>
                </label>
              )}
            </fieldset>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1">
                <label htmlFor={`${id}-doc`} className={labelStyles}>
                  서면 승인 문서 번호
                </label>
                <input
                  id={`${id}-doc`}
                  className={inputStyles}
                  maxLength={100}
                  required
                  value={doc}
                  onChange={(e) => setDoc(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <label htmlFor={`${id}-approver`} className={labelStyles}>
                  승인자(직위·이름)
                </label>
                <input
                  id={`${id}-approver`}
                  className={inputStyles}
                  maxLength={100}
                  required
                  value={approver}
                  onChange={(e) => setApprover(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <label htmlFor={`${id}-start`} className={labelStyles}>
                  허용 시작
                </label>
                <input
                  id={`${id}-start`}
                  type="datetime-local"
                  className={inputStyles}
                  required
                  value={start}
                  onChange={(e) => setStart(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <label htmlFor={`${id}-end`} className={labelStyles}>
                  허용 끝(최대 31일)
                </label>
                <input
                  id={`${id}-end`}
                  type="datetime-local"
                  className={inputStyles}
                  required
                  value={end}
                  onChange={(e) => setEnd(e.target.value)}
                />
              </div>
            </div>
            {error && <ErrorAlert>{error}</ErrorAlert>}
            <div className="flex justify-end">
              <button
                type="submit"
                className={buttonStyles.primary}
                disabled={
                  pending ||
                  doc.trim() === "" ||
                  approver.trim() === "" ||
                  (mode === "active" && (!testEnv || productionTargets > 0))
                }
              >
                {pending && (
                  <LoaderCircle
                    aria-hidden="true"
                    className="size-4 animate-spin"
                  />
                )}
                {mode === "active" ? "능동 스캔 요청" : "관찰 스캔 요청"}
              </button>
            </div>
          </form>
        )}
        {editable && active && error && <ErrorAlert>{error}</ErrorAlert>}
      </div>
    </details>
  );
}
