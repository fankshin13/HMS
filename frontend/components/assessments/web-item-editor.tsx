"use client";

import {
  ArrowDown,
  ArrowUp,
  CircleDashed,
  ImagePlus,
  LoaderCircle,
  Plus,
  Trash2,
} from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useState, useTransition } from "react";
import { z } from "zod";
import {
  saveWebFinding,
  setWebRecheck,
} from "@/app/(shell)/assessments/web-actions";
import { ItemStatusBadge } from "@/components/assessment/item-status-badge";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import {
  RECHECK_LABELS,
  UNCHECKED_LABEL,
  WEB_LIMITS,
  WEB_STATUS_LABELS,
  type WebStatus,
  type WebStep,
} from "@/lib/assessments/web";

export type WebItem = {
  resultId: string;
  itemCode: string;
  refCode: string | null;
  name: string;
  criteria: string;
  vulnerableCondition: string;
  remediationGuide: string;
  /** null: 미점검(아직 판정하지 않음) */
  status: WebStatus | null;
  /** Burp·ZAP 결과로 채운 초안(담당자 확인 전) */
  toolDraft: boolean;
  /** 발견 내용을 채운 도구(burp·zap). 빈 배열이면 직접 입력 */
  toolNames: string[];
  finding: {
    pageMenu: string;
    uris: string;
    parameters: string;
    summary: string;
    remediation: string;
    note: string;
    recheckStatus: "good" | "vulnerable" | null;
    recheckedLabel: string | null;
  } | null;
  steps: WebStep[];
};

type Mode = "draft" | "completed" | "view";

const uploadSchema = z.object({ path: z.string() });
const uploadErrorSchema = z.object({
  error: z.object({ message: z.string() }),
});

const textareaStyles = `${inputStyles} min-h-20 py-2`;

/** 점검 항목 1개: 판정(양호·취약·해당없음)과 취약일 때 발견 내용·재현 절차·화면 캡처 */
export function WebItemEditor({
  runId,
  item,
  mode,
}: {
  runId: string;
  item: WebItem;
  mode: Mode;
}) {
  const router = useRouter();
  const formId = useId();
  const [status, setStatus] = useState<WebStatus | null>(item.status);
  const [fields, setFields] = useState({
    pageMenu: item.finding?.pageMenu ?? "",
    uris: item.finding?.uris ?? "",
    parameters: item.finding?.parameters ?? "",
    summary: item.finding?.summary ?? "",
    remediation: item.finding?.remediation ?? item.remediationGuide,
    note: item.finding?.note ?? "",
  });
  const [steps, setSteps] = useState<WebStep[]>(item.steps);
  const [dirty, setDirty] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [pending, startTransition] = useTransition();
  const editable = mode !== "view";
  const missingSummary =
    item.status === "vulnerable" && (item.finding?.summary ?? "") === "";

  const save = (nextStatus: WebStatus) =>
    startTransition(async () => {
      setError(null);
      setSaved(false);
      const result = await saveWebFinding({
        resultId: item.resultId,
        status: nextStatus,
        ...fields,
        steps,
      });
      if (!result.ok) {
        setError(result.message);
        return;
      }
      setDirty(false);
      setSaved(true);
      router.refresh();
    });

  // 양호·해당없음은 고르는 즉시 저장, 취약은 내용 요약을 입력한 뒤 저장
  const choose = (next: WebStatus) => {
    setStatus(next);
    setSaved(false);
    if (next !== "vulnerable" && mode === "draft") {
      if (
        item.status === "vulnerable" &&
        item.finding &&
        !window.confirm(
          "취약에서 바꾸면 입력한 발견 내용과 화면 캡처가 지워집니다. 바꿀까요?",
        )
      ) {
        setStatus(item.status);
        return;
      }
      save(next);
    }
  };

  const update = (key: keyof typeof fields, value: string) => {
    setFields((prev) => ({ ...prev, [key]: value }));
    setDirty(true);
    setSaved(false);
  };
  const updateSteps = (next: WebStep[]) => {
    setSteps(next);
    setDirty(true);
    setSaved(false);
  };

  const upload = async (index: number, file: File) => {
    setError(null);
    if (file.size > WEB_LIMITS.maxImageBytes) {
      setError("화면 캡처는 10MB 이하여야 합니다.");
      return;
    }
    setUploading(true);
    try {
      const body = new FormData();
      body.append("file", file);
      const response = await fetch(
        `/api/assessments/${runId}/web/screenshots`,
        { method: "POST", body },
      );
      const json: unknown = await response.json().catch(() => null);
      const ok = uploadSchema.safeParse(json);
      if (!response.ok || !ok.success) {
        const failed = uploadErrorSchema.safeParse(json);
        setError(
          failed.success
            ? failed.data.error.message
            : "화면 캡처를 올리지 못했습니다.",
        );
        return;
      }
      updateSteps(
        steps.map((s, i) =>
          i === index ? { ...s, image_path: ok.data.path } : s,
        ),
      );
    } finally {
      setUploading(false);
    }
  };

  const move = (index: number, delta: number) => {
    const target = index + delta;
    if (target < 0 || target >= steps.length) return;
    const next = [...steps];
    const [moved] = next.splice(index, 1);
    if (moved) next.splice(target, 0, moved);
    updateSteps(next);
  };

  const showDetail = status === "vulnerable";

  return (
    <details className="group" open={missingSummary || undefined}>
      <summary className="grid min-h-11 cursor-pointer grid-cols-[4.5rem_1fr_auto] items-center gap-x-3 px-3 py-2">
        <span className="font-mono text-caption">
          {item.itemCode}
          {item.refCode && (
            <span className="block text-muted-foreground">{item.refCode}</span>
          )}
        </span>
        <span className="min-w-0">
          <span className="block font-medium">{item.name}</span>
          {item.toolDraft && (
            <span className="block text-caption font-medium">
              도구 초안({toolLabel(item.toolNames)}) — 확인 필요
            </span>
          )}
          {missingSummary && (
            <span className="block text-caption text-status-danger">
              내용 요약 입력 필요
            </span>
          )}
          {item.finding?.recheckStatus && (
            <span className="block text-caption text-muted-foreground">
              이행점검: {RECHECK_LABELS[item.finding.recheckStatus]}
            </span>
          )}
        </span>
        {item.status === null ? (
          <UncheckedBadge />
        ) : (
          <ItemStatusBadge status={item.status} />
        )}
      </summary>

      <div className="flex flex-col gap-4 border-t border-border bg-card px-3 py-3">
        <dl className="grid gap-2 text-body">
          <div>
            <dt className="text-caption text-muted-foreground">점검 내용</dt>
            <dd>{item.criteria}</dd>
          </div>
          <div>
            <dt className="text-caption text-muted-foreground">취약 기준</dt>
            <dd>{item.vulnerableCondition}</dd>
          </div>
        </dl>

        {mode === "draft" ? (
          <fieldset className="flex flex-col gap-2">
            <legend className={`${labelStyles} mb-1`}>판정</legend>
            <div className="flex flex-wrap gap-2">
              {(["good", "vulnerable", "na"] as const).map((value) => (
                <label
                  key={value}
                  className={`inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-md border px-3 ${
                    status === value
                      ? "border-primary font-semibold"
                      : "border-border"
                  }`}
                >
                  <input
                    type="radio"
                    name={`${formId}-status`}
                    className="size-4"
                    checked={status === value}
                    disabled={pending}
                    onChange={() => choose(value)}
                  />
                  {WEB_STATUS_LABELS[value]}
                </label>
              ))}
            </div>
          </fieldset>
        ) : (
          <p className="text-body">
            판정:{" "}
            <strong>
              {item.status === null
                ? UNCHECKED_LABEL
                : WEB_STATUS_LABELS[item.status]}
            </strong>
          </p>
        )}

        {showDetail && (
          <form
            className="flex flex-col gap-3"
            onSubmit={(event) => {
              event.preventDefault();
              save(status);
            }}
          >
            <fieldset disabled={!editable} className="contents">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="페이지 메뉴" hint="예: 고객센터 > 공지사항">
                  <input
                    className={inputStyles}
                    maxLength={WEB_LIMITS.pageMenu}
                    value={fields.pageMenu}
                    onChange={(e) => update("pageMenu", e.target.value)}
                  />
                </Field>
                <Field label="파라미터" hint="예: keyword, id">
                  <input
                    className={inputStyles}
                    maxLength={WEB_LIMITS.parameters}
                    value={fields.parameters}
                    onChange={(e) => update("parameters", e.target.value)}
                  />
                </Field>
              </div>
              <Field label="URI" hint="여러 개면 줄을 바꿔 입력">
                <textarea
                  className={textareaStyles}
                  maxLength={WEB_LIMITS.uris}
                  value={fields.uris}
                  onChange={(e) => update("uris", e.target.value)}
                />
              </Field>
              <Field
                label="내용 요약(필수)"
                hint="보고서의 점검 결과에 들어갑니다"
              >
                <textarea
                  className={textareaStyles}
                  maxLength={WEB_LIMITS.summary}
                  required
                  value={fields.summary}
                  onChange={(e) => update("summary", e.target.value)}
                />
              </Field>
              <Field label="해결 방안" hint="기본값은 KISA 가이드의 조치 방법">
                <textarea
                  className={textareaStyles}
                  maxLength={WEB_LIMITS.remediation}
                  value={fields.remediation}
                  onChange={(e) => update("remediation", e.target.value)}
                />
              </Field>
              <Field label="비고">
                <input
                  className={inputStyles}
                  maxLength={WEB_LIMITS.note}
                  value={fields.note}
                  onChange={(e) => update("note", e.target.value)}
                />
              </Field>

              <div className="flex flex-col gap-2">
                <span className={labelStyles}>
                  재현 절차({steps.length}/{WEB_LIMITS.maxSteps})
                </span>
                <ol className="flex flex-col gap-3">
                  {steps.map((step, index) => (
                    <li
                      key={index}
                      className="flex flex-col gap-2 rounded-md border border-border bg-background p-2"
                    >
                      <div className="flex items-start gap-2">
                        <span className="mt-2 w-6 shrink-0 text-caption text-muted-foreground">
                          {index + 1}.
                        </span>
                        <textarea
                          className={`${textareaStyles} min-h-11`}
                          aria-label={`재현 절차 ${index + 1}단계 설명`}
                          maxLength={WEB_LIMITS.stepDescription}
                          value={step.description}
                          onChange={(e) =>
                            updateSteps(
                              steps.map((s, i) =>
                                i === index
                                  ? { ...s, description: e.target.value }
                                  : s,
                              ),
                            )
                          }
                        />
                      </div>
                      {step.image_path && (
                        // 같은 워크스페이스 구성원만 볼 수 있는 내부 API 로 보여 준다
                        // eslint-disable-next-line @next/next/no-img-element
                        <img
                          src={`/api/assessments/${runId}/web/screenshots?path=${encodeURIComponent(step.image_path)}`}
                          alt={`재현 절차 ${index + 1}단계 화면 캡처`}
                          className="max-h-80 w-auto self-start rounded-md border border-border"
                        />
                      )}
                      {editable && (
                        <div className="flex flex-wrap gap-2">
                          <label
                            className={`${buttonStyles.secondary} cursor-pointer`}
                          >
                            <ImagePlus aria-hidden="true" className="size-4" />
                            {step.image_path ? "캡처 바꾸기" : "화면 캡처 첨부"}
                            <input
                              type="file"
                              accept="image/png,image/jpeg"
                              className="sr-only"
                              disabled={uploading}
                              onChange={(e) => {
                                const file = e.target.files?.[0];
                                e.target.value = "";
                                if (file) void upload(index, file);
                              }}
                            />
                          </label>
                          {step.image_path && (
                            <button
                              type="button"
                              className={buttonStyles.secondary}
                              onClick={() =>
                                updateSteps(
                                  steps.map((s, i) =>
                                    i === index
                                      ? { ...s, image_path: null }
                                      : s,
                                  ),
                                )
                              }
                            >
                              캡처 빼기
                            </button>
                          )}
                          <button
                            type="button"
                            className={buttonStyles.secondary}
                            aria-label={`${index + 1}단계 위로`}
                            disabled={index === 0}
                            onClick={() => move(index, -1)}
                          >
                            <ArrowUp aria-hidden="true" className="size-4" />
                          </button>
                          <button
                            type="button"
                            className={buttonStyles.secondary}
                            aria-label={`${index + 1}단계 아래로`}
                            disabled={index === steps.length - 1}
                            onClick={() => move(index, 1)}
                          >
                            <ArrowDown aria-hidden="true" className="size-4" />
                          </button>
                          <button
                            type="button"
                            className={buttonStyles.secondary}
                            aria-label={`${index + 1}단계 삭제`}
                            onClick={() =>
                              updateSteps(steps.filter((_, i) => i !== index))
                            }
                          >
                            <Trash2 aria-hidden="true" className="size-4" />
                          </button>
                        </div>
                      )}
                    </li>
                  ))}
                </ol>
                {editable && steps.length < WEB_LIMITS.maxSteps && (
                  <button
                    type="button"
                    className={`${buttonStyles.secondary} self-start`}
                    onClick={() =>
                      updateSteps([
                        ...steps,
                        { description: "", image_path: null },
                      ])
                    }
                  >
                    <Plus aria-hidden="true" className="size-4" />
                    단계 추가
                  </button>
                )}
              </div>
            </fieldset>

            {editable && (
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="submit"
                  className={buttonStyles.primary}
                  disabled={pending || uploading}
                >
                  {(pending || uploading) && (
                    <LoaderCircle
                      aria-hidden="true"
                      className="size-4 animate-spin"
                    />
                  )}
                  {mode === "draft" && item.toolDraft
                    ? "확인하고 취약으로 판정"
                    : mode === "draft" && item.status !== "vulnerable"
                      ? "취약으로 저장"
                      : "발견 내용 저장"}
                </button>
                {dirty && (
                  <span className="text-caption text-muted-foreground">
                    저장하지 않은 변경이 있습니다.
                  </span>
                )}
                {saved && !dirty && (
                  <span role="status" className="text-caption text-status-safe">
                    저장했습니다.
                  </span>
                )}
              </div>
            )}
          </form>
        )}

        {mode === "completed" &&
          item.status === "vulnerable" &&
          item.finding && (
            <RecheckControl
              runId={runId}
              resultId={item.resultId}
              current={item.finding.recheckStatus}
              label={item.finding.recheckedLabel}
            />
          )}
        {error && <ErrorAlert>{error}</ErrorAlert>}
        {!showDetail && saved && (
          <span role="status" className="text-caption text-status-safe">
            저장했습니다.
          </span>
        )}
      </div>
    </details>
  );
}

function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <label className="flex flex-col gap-1">
      <span className={labelStyles}>
        {label}
        {hint && (
          <span className="ml-2 text-caption font-normal text-muted-foreground">
            {hint}
          </span>
        )}
      </span>
      {children}
    </label>
  );
}

/** 이행점검(조치 후 재점검) 결과 */
function RecheckControl({
  runId,
  resultId,
  current,
  label,
}: {
  runId: string;
  resultId: string;
  current: "good" | "vulnerable" | null;
  label: string | null;
}) {
  const router = useRouter();
  const selectId = useId();
  const [error, setError] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();
  const change = (value: string) =>
    startTransition(async () => {
      setError(null);
      const status = value === "good" || value === "vulnerable" ? value : null;
      const result = await setWebRecheck({ runId, resultId, status });
      if (!result.ok) setError(result.message);
      else router.refresh();
    });
  return (
    <div className="flex flex-col gap-1 border-t border-border pt-3">
      <label htmlFor={selectId} className={labelStyles}>
        이행점검 결과
        {label && (
          <span className="ml-2 text-caption font-normal text-muted-foreground">
            {label} 기록
          </span>
        )}
      </label>
      <select
        id={selectId}
        className={`${inputStyles} max-w-60`}
        value={current ?? ""}
        disabled={pending}
        onChange={(e) => change(e.target.value)}
      >
        <option value="">미실시</option>
        <option value="good">{RECHECK_LABELS.good}</option>
        <option value="vulnerable">{RECHECK_LABELS.vulnerable}</option>
      </select>
      {error && <ErrorAlert>{error}</ErrorAlert>}
    </div>
  );
}

/** 미점검: 색만으로 구분하지 않도록 점선 아이콘과 글자를 함께 쓴다. */
function UncheckedBadge() {
  return (
    <span className="inline-flex items-center gap-1 font-medium text-muted-foreground">
      <CircleDashed aria-hidden="true" className="size-4 shrink-0" />
      {UNCHECKED_LABEL}
    </span>
  );
}

function toolLabel(names: string[]): string {
  const labels = names.map((name) =>
    name === "burp" ? "Burp Suite" : name === "zap" ? "OWASP ZAP" : name,
  );
  return labels.length > 0 ? labels.join("·") : "도구";
}
