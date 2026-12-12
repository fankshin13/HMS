"use client";

import { LoaderCircle, Plus, X } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useId, useState, useTransition } from "react";
import { addWebUrl, setWebTarget } from "@/app/(shell)/assessments/web-actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles } from "@/components/common/form-styles";
import { WEB_LIMITS } from "@/lib/assessments/web";

type Target = {
  assetId: string;
  url: string;
  serviceName: string | null;
  vulnerable: number;
  unchecked: number;
};

/** 점검 대상 URL 목록(URL 별 취약 건수). 입력 중이면 URL 을 추가·뺄 수 있다. */
export function WebTargetPanel({
  runId,
  targets,
  currentAssetId,
  editable,
  addable,
}: {
  runId: string;
  targets: Target[];
  currentAssetId: string | null;
  editable: boolean;
  addable: { id: string; url: string; serviceName: string | null }[];
}) {
  const router = useRouter();
  const selectId = useId();
  const [pick, setPick] = useState("");
  const [draft, setDraft] = useState({ url: "", ip: "", serviceName: "" });
  const [error, setError] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();
  const base = `/assessments/${runId}/web`;

  const run = (
    job: () => Promise<{ ok: true } | { ok: false; message: string }>,
    after?: () => void,
  ) =>
    startTransition(async () => {
      setError(null);
      const result = await job();
      if (!result.ok) {
        setError(result.message);
        return;
      }
      after?.();
      router.refresh();
    });

  const remove = (target: Target) => {
    if (
      !window.confirm(
        `${target.url} 을(를) 점검 대상에서 뺄까요? 이 URL 에 입력한 판정·발견 내용도 함께 지워집니다.`,
      )
    )
      return;
    run(
      () => setWebTarget({ runId, assetId: target.assetId, include: false }),
      () => {
        if (target.assetId === currentAssetId) router.push(base);
      },
    );
  };

  return (
    <aside aria-label="점검 대상 URL" className="flex flex-col gap-3">
      <h2 className="text-h3 font-semibold">
        점검 대상 URL ({targets.length})
      </h2>
      <ul className="flex max-h-[60vh] flex-col overflow-y-auto rounded-md border border-border">
        {targets.map((t) => {
          const active = t.assetId === currentAssetId;
          return (
            <li
              key={t.assetId}
              className="flex items-stretch border-b border-border last:border-b-0"
            >
              <Link
                href={`${base}?asset=${t.assetId}`}
                aria-current={active ? "page" : undefined}
                className={`flex min-h-11 min-w-0 flex-1 flex-col justify-center px-3 py-2 ${
                  active ? "bg-card font-semibold" : "hover:bg-card"
                }`}
              >
                <span className="break-all text-body">{t.url}</span>
                <span className="text-caption text-muted-foreground">
                  {t.serviceName ? `${t.serviceName} · ` : ""}
                  {t.vulnerable > 0 ? `취약 ${t.vulnerable}건` : "취약 없음"}
                  {t.unchecked > 0 && (
                    <span className="font-medium text-foreground">
                      {` · 미점검 ${t.unchecked}건`}
                    </span>
                  )}
                </span>
              </Link>
              {editable && (
                <button
                  type="button"
                  className="inline-flex w-11 shrink-0 items-center justify-center hover:bg-border"
                  aria-label={`${t.url} 점검 대상에서 빼기`}
                  disabled={pending}
                  onClick={() => remove(t)}
                >
                  <X aria-hidden="true" className="size-4" />
                </button>
              )}
            </li>
          );
        })}
      </ul>

      {editable && targets.length < WEB_LIMITS.maxTargets && (
        <div className="flex flex-col gap-3 rounded-md border border-border p-3">
          {addable.length > 0 && (
            <div className="flex flex-col gap-1">
              <label htmlFor={selectId} className="text-caption">
                등록된 웹 자산 추가
              </label>
              <select
                id={selectId}
                className={inputStyles}
                value={pick}
                onChange={(e) => setPick(e.target.value)}
              >
                <option value="">URL 고르기</option>
                {addable.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.url}
                    {a.serviceName ? ` (${a.serviceName})` : ""}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className={buttonStyles.secondary}
                disabled={pending || !pick}
                onClick={() =>
                  run(
                    () => setWebTarget({ runId, assetId: pick, include: true }),
                    () => setPick(""),
                  )
                }
              >
                <Plus aria-hidden="true" className="size-4" />
                대상에 추가
              </button>
            </div>
          )}
          <div className="flex flex-col gap-1">
            <span className="text-caption">새 URL 추가</span>
            <input
              className={inputStyles}
              aria-label="새 URL"
              placeholder="www.example.com/admin"
              value={draft.url}
              onChange={(e) => setDraft({ ...draft, url: e.target.value })}
            />
            <input
              className={inputStyles}
              aria-label="공인 IP(선택)"
              placeholder="공인 IP(선택)"
              value={draft.ip}
              onChange={(e) => setDraft({ ...draft, ip: e.target.value })}
            />
            <input
              className={inputStyles}
              aria-label="서비스명(선택)"
              placeholder="서비스명(선택)"
              maxLength={WEB_LIMITS.serviceName}
              value={draft.serviceName}
              onChange={(e) =>
                setDraft({ ...draft, serviceName: e.target.value })
              }
            />
            <button
              type="button"
              className={buttonStyles.secondary}
              disabled={pending || draft.url.trim() === ""}
              onClick={() =>
                run(
                  async () => {
                    const r = await addWebUrl({ runId, ...draft });
                    return r.ok ? { ok: true } : r;
                  },
                  () => setDraft({ url: "", ip: "", serviceName: "" }),
                )
              }
            >
              {pending ? (
                <LoaderCircle
                  aria-hidden="true"
                  className="size-4 animate-spin"
                />
              ) : (
                <Plus aria-hidden="true" className="size-4" />
              )}
              URL 추가
            </button>
          </div>
        </div>
      )}
      {error && <ErrorAlert>{error}</ErrorAlert>}
    </aside>
  );
}
