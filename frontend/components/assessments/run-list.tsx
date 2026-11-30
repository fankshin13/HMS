"use client";

import { LoaderCircle, Trash2, X } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useId, useRef, useState } from "react";
import { z } from "zod";
import { buttonStyles } from "@/components/common/button-styles";
import { MAX_BULK_PURGE } from "@/lib/assessments/purge-limits";

export type RunRow = {
  id: string;
  title: string;
  statusLabel: string;
  statusTone: string;
  inProgress: boolean;
  totalAssets: number;
  vulnerable: number;
  createdLabel: string;
  purgedLabel: string | null;
};

const responseSchema = z.object({
  purged: z.number(),
  failed: z.number(),
  results: z.array(
    z.object({
      run_id: z.string(),
      ok: z.boolean(),
      message: z.string().optional(),
    }),
  ),
});

/** 진단 차수 목록. 소유자·작업자는 여러 차수를 골라 원본 로그를 한 번에 파기할 수 있다. */
export function RunList({
  runs,
  canPurge,
}: {
  runs: RunRow[];
  canPurge: boolean;
}) {
  const router = useRouter();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<{
    tone: "ok" | "error";
    text: string;
  } | null>(null);

  const purgeable = runs.filter((r) => !r.purgedLabel && !r.inProgress);
  const allSelected =
    purgeable.length > 0 && purgeable.every((r) => selected.has(r.id));

  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const toggleAll = () =>
    setSelected(allSelected ? new Set() : new Set(purgeable.map((r) => r.id)));

  const purge = async () => {
    setPending(true);
    setMessage(null);
    try {
      const response = await fetch("/api/assessments/purge-raw", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirm_purge: true, run_ids: [...selected] }),
      });
      const parsed = responseSchema.safeParse(
        await response.json().catch(() => null),
      );
      if (!response.ok || !parsed.success) {
        setMessage({
          tone: "error",
          text: "원본 로그를 파기하지 못했습니다. 다시 시도해 주세요.",
        });
        return;
      }
      const { purged, failed, results } = parsed.data;
      const firstError = results.find((r) => !r.ok)?.message;
      setMessage(
        failed === 0
          ? {
              tone: "ok",
              text: `${purged}건의 원본 로그를 영구 삭제했습니다. 판정 결과와 보고서는 그대로 남아 있습니다.`,
            }
          : {
              tone: "error",
              text: `${purged}건 파기, ${failed}건 실패했습니다.${firstError ? ` (${firstError})` : ""}`,
            },
      );
      setSelected(new Set(results.filter((r) => !r.ok).map((r) => r.run_id)));
      dialogRef.current?.close();
      router.refresh();
    } catch {
      setMessage({
        tone: "error",
        text: "네트워크 오류로 파기하지 못했습니다. 다시 시도해 주세요.",
      });
    } finally {
      setPending(false);
    }
  };

  return (
    <div className="flex flex-col gap-3">
      {canPurge && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="flex min-h-11 items-center gap-2 text-body">
            <input
              type="checkbox"
              className="size-5 accent-primary disabled:cursor-not-allowed disabled:opacity-30"
              checked={allSelected}
              disabled={purgeable.length === 0}
              onChange={toggleAll}
            />
            원본이 남은 차수 모두 선택 ({purgeable.length}건)
          </label>
          <button
            type="button"
            className={buttonStyles.secondary}
            aria-haspopup="dialog"
            disabled={selected.size === 0 || selected.size > MAX_BULK_PURGE}
            onClick={() => dialogRef.current?.showModal()}
          >
            <Trash2 aria-hidden="true" className="size-4" />
            선택한 {selected.size}건 원본 로그 파기
          </button>
        </div>
      )}
      {message && (
        <p
          role="status"
          className={`text-body ${message.tone === "error" ? "text-status-danger" : "text-status-safe"}`}
        >
          {message.text}
        </p>
      )}

      <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
        {runs.map((run) => {
          const disabled = Boolean(run.purgedLabel) || run.inProgress;
          return (
            <li key={run.id} className="flex items-stretch">
              {canPurge && (
                <label className="flex w-11 shrink-0 items-center justify-center">
                  <span className="sr-only">{run.title} 선택</span>
                  <input
                    type="checkbox"
                    className="size-5 accent-primary disabled:cursor-not-allowed disabled:opacity-30"
                    checked={selected.has(run.id)}
                    disabled={disabled}
                    onChange={() => toggle(run.id)}
                  />
                </label>
              )}
              <Link
                href={`/assessments/${run.id}`}
                className={`grid min-h-11 flex-1 grid-cols-[1fr_auto] items-center gap-x-3 gap-y-1 py-2 pr-3 hover:bg-card sm:grid-cols-[1fr_8rem_6rem_7rem] ${canPurge ? "" : "pl-3"}`}
              >
                <span className="min-w-0">
                  <span className="block truncate font-medium">
                    {run.title}
                  </span>
                  <span className="block text-caption text-muted-foreground">
                    {run.createdLabel} 등록
                    {run.purgedLabel
                      ? ` · 원본 파기됨(${run.purgedLabel})`
                      : " · 원본 보관 중"}
                    <span className="sm:hidden">
                      {" "}
                      · 자산 {run.totalAssets}대 · 취약 {run.vulnerable}건
                    </span>
                  </span>
                </span>
                <span className="hidden text-body sm:block">
                  자산 {run.totalAssets}대
                </span>
                <span className="hidden text-body sm:block">
                  취약 {run.vulnerable.toLocaleString("ko-KR")}
                </span>
                <span className={`text-body font-medium ${run.statusTone}`}>
                  {run.statusLabel}
                </span>
              </Link>
            </li>
          );
        })}
      </ul>

      <dialog
        ref={dialogRef}
        aria-labelledby={titleId}
        className="m-auto w-[calc(100%-2rem)] max-w-lg rounded-md border border-border bg-card p-0 text-foreground backdrop:bg-background/80"
      >
        <div className="flex items-center justify-between border-b border-border px-4 py-2">
          <h2 id={titleId} className="text-h3">
            원본 진단 로그 영구 삭제
          </h2>
          <button
            type="button"
            aria-label="닫기"
            onClick={() => dialogRef.current?.close()}
            className="inline-flex size-11 items-center justify-center rounded-md hover:bg-border"
          >
            <X aria-hidden="true" className="size-5" />
          </button>
        </div>
        <div className="flex flex-col gap-4 p-4">
          <p className="text-body">
            선택한 {selected.size}건의 원본 진단 로그(업로드한 결과 파일)를 영구
            삭제합니다. 계속 진행하시겠습니까?
          </p>
          <p className="text-caption text-muted-foreground">
            판정 결과, 판정 변경 이력, 생성된 보고서는 그대로 남습니다. 원본
            로그는 복구할 수 없고, 파기 기록은 감사 로그에 남습니다.
          </p>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              className={buttonStyles.secondary}
              onClick={() => dialogRef.current?.close()}
            >
              취소
            </button>
            <button
              type="button"
              className={buttonStyles.primary}
              disabled={pending}
              onClick={purge}
            >
              {pending && (
                <LoaderCircle
                  aria-hidden="true"
                  className="size-4 motion-safe:animate-spin"
                />
              )}
              영구 삭제
            </button>
          </div>
        </div>
      </dialog>
    </div>
  );
}
