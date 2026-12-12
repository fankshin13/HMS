"use client";

import { LoaderCircle, Plus, X } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useId, useMemo, useState, useTransition } from "react";
import { createWebAssessment } from "@/app/(shell)/assessments/web-actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import {
  type NewUrl,
  WEB_LIMITS,
  newUrlSchema,
  normalizeWebUrl,
} from "@/lib/assessments/web";

export type WebAssetOption = {
  id: string;
  url: string;
  ip: string | null;
  serviceName: string | null;
  assessed: boolean;
};

/** 웹 진단 차수 만들기: 등록된 웹 자산(URL)을 고르고, 없는 URL 은 바로 추가한다. */
export function WebCreateForm({
  defaultTitle,
  assets,
}: {
  defaultTitle: string;
  assets: WebAssetOption[];
}) {
  const router = useRouter();
  const titleId = useId();
  const filterId = useId();
  const [title, setTitle] = useState(defaultTitle);
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [newUrls, setNewUrls] = useState<NewUrl[]>([]);
  const [draft, setDraft] = useState({ url: "", ip: "", serviceName: "" });
  const [draftError, setDraftError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();

  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return assets;
    return assets.filter(
      (a) =>
        a.url.toLowerCase().includes(q) ||
        (a.serviceName ?? "").toLowerCase().includes(q) ||
        (a.ip ?? "").includes(q),
    );
  }, [assets, filter]);

  const total = selected.size + newUrls.length;
  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const allVisible =
    visible.length > 0 && visible.every((a) => selected.has(a.id));
  const toggleVisible = () =>
    setSelected((prev) => {
      const next = new Set(prev);
      for (const a of visible) {
        if (allVisible) next.delete(a.id);
        else next.add(a.id);
      }
      return next;
    });

  const addDraft = () => {
    setDraftError(null);
    const parsed = newUrlSchema.safeParse(draft);
    if (!parsed.success) {
      setDraftError(
        parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
      );
      return;
    }
    const normalized = normalizeWebUrl(parsed.data.url);
    if (!normalized) {
      setDraftError("URL 형식이 올바르지 않습니다(예: www.example.com/admin).");
      return;
    }
    const existing = assets.find(
      (a) => a.url.toLowerCase() === normalized.toLowerCase(),
    );
    if (existing) {
      setSelected((prev) => new Set(prev).add(existing.id));
      setDraft({ url: "", ip: "", serviceName: "" });
      return;
    }
    if (
      newUrls.some(
        (u) =>
          normalizeWebUrl(u.url)?.toLowerCase() === normalized.toLowerCase(),
      )
    ) {
      setDraftError("이미 추가한 URL 입니다.");
      return;
    }
    setNewUrls((prev) => [...prev, { ...parsed.data, url: normalized }]);
    setDraft({ url: "", ip: "", serviceName: "" });
  };

  const submit = () =>
    startTransition(async () => {
      setError(null);
      const result = await createWebAssessment({
        title,
        assetIds: [...selected],
        newUrls,
      });
      if (!result.ok) {
        setError(result.message);
        return;
      }
      router.push(`/assessments/${result.value}/web`);
    });

  return (
    <form
      className="flex max-w-4xl flex-col gap-6"
      onSubmit={(event) => {
        event.preventDefault();
        submit();
      }}
    >
      <div className="flex flex-col gap-1">
        <label htmlFor={titleId} className={labelStyles}>
          진단명
        </label>
        <input
          id={titleId}
          className={inputStyles}
          value={title}
          maxLength={WEB_LIMITS.maxTitle}
          onChange={(e) => setTitle(e.target.value)}
          required
        />
      </div>

      <fieldset className="flex flex-col gap-3">
        <legend className={`${labelStyles} mb-2`}>
          점검 대상 URL ({total.toLocaleString("ko-KR")}개 선택, 최대{" "}
          {WEB_LIMITS.maxTargets}개)
        </legend>
        {assets.length === 0 ? (
          <p className="text-body text-muted-foreground">
            등록된 웹 자산이 없습니다. 아래에서 URL 을 직접 추가하거나,{" "}
            <Link href="/assets/register" className="underline">
              자산 목록 &gt; 자산 대장 등록(엑셀)
            </Link>
            에서 대장 종류 &apos;웹·앱&apos; 으로 웹·앱 서비스 시트를 먼저 올려
            주세요(소유자 권한).
          </p>
        ) : (
          <>
            <div className="flex flex-wrap items-end gap-2">
              <div className="flex min-w-60 flex-1 flex-col gap-1">
                <label htmlFor={filterId} className="text-caption">
                  URL·서비스명·IP 검색
                </label>
                <input
                  id={filterId}
                  className={inputStyles}
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                />
              </div>
              <button
                type="button"
                className={buttonStyles.secondary}
                onClick={toggleVisible}
              >
                {allVisible ? "보이는 URL 선택 해제" : "보이는 URL 모두 선택"}
              </button>
            </div>
            <ul className="flex max-h-96 flex-col divide-y divide-border overflow-y-auto rounded-md border border-border">
              {visible.map((asset) => (
                <li key={asset.id}>
                  <label className="flex min-h-11 cursor-pointer items-center gap-3 px-3 py-2">
                    <input
                      type="checkbox"
                      className="size-4"
                      checked={selected.has(asset.id)}
                      onChange={() => toggle(asset.id)}
                    />
                    <span className="min-w-0 flex-1">
                      <span className="block break-all font-medium">
                        {asset.url}
                      </span>
                      <span className="block text-caption text-muted-foreground">
                        {[asset.serviceName, asset.ip]
                          .filter(Boolean)
                          .join(" · ") || "서비스명·IP 없음"}
                        {asset.assessed ? " · 점검 이력 있음" : ""}
                      </span>
                    </span>
                  </label>
                </li>
              ))}
              {visible.length === 0 && (
                <li className="px-3 py-2 text-body text-muted-foreground">
                  검색 결과가 없습니다.
                </li>
              )}
            </ul>
          </>
        )}
      </fieldset>

      <fieldset className="flex flex-col gap-3 rounded-md border border-border p-3">
        <legend className={`${labelStyles} px-1`}>URL 직접 추가</legend>
        <div className="grid gap-2 sm:grid-cols-[2fr_1fr_1fr_auto] sm:items-end">
          <label className="flex flex-col gap-1 text-caption">
            URL
            <input
              className={inputStyles}
              placeholder="www.example.com/admin"
              value={draft.url}
              onChange={(e) => setDraft({ ...draft, url: e.target.value })}
            />
          </label>
          <label className="flex flex-col gap-1 text-caption">
            공인 IP(선택)
            <input
              className={inputStyles}
              value={draft.ip}
              onChange={(e) => setDraft({ ...draft, ip: e.target.value })}
            />
          </label>
          <label className="flex flex-col gap-1 text-caption">
            서비스명(선택)
            <input
              className={inputStyles}
              value={draft.serviceName}
              maxLength={WEB_LIMITS.serviceName}
              onChange={(e) =>
                setDraft({ ...draft, serviceName: e.target.value })
              }
            />
          </label>
          <button
            type="button"
            className={buttonStyles.secondary}
            onClick={addDraft}
          >
            <Plus aria-hidden="true" className="size-4" />
            추가
          </button>
        </div>
        {draftError && <ErrorAlert>{draftError}</ErrorAlert>}
        {newUrls.length > 0 && (
          <ul className="flex flex-col gap-1">
            {newUrls.map((u, index) => (
              <li
                key={u.url}
                className="flex items-center justify-between gap-2 rounded-md bg-card px-3 py-1"
              >
                <span className="min-w-0 break-all text-body">
                  {u.url}
                  <span className="text-caption text-muted-foreground">
                    {[u.serviceName, u.ip].filter(Boolean).length > 0
                      ? ` · ${[u.serviceName, u.ip].filter(Boolean).join(" · ")}`
                      : ""}{" "}
                    (새 웹 자산으로 등록)
                  </span>
                </span>
                <button
                  type="button"
                  className="inline-flex size-11 items-center justify-center rounded-md hover:bg-border"
                  aria-label={`${u.url} 빼기`}
                  onClick={() =>
                    setNewUrls((prev) => prev.filter((_, i) => i !== index))
                  }
                >
                  <X aria-hidden="true" className="size-4" />
                </button>
              </li>
            ))}
          </ul>
        )}
      </fieldset>

      {error && <ErrorAlert>{error}</ErrorAlert>}
      <div>
        <button
          type="submit"
          className={buttonStyles.primary}
          disabled={pending || total === 0 || total > WEB_LIMITS.maxTargets}
        >
          {pending && (
            <LoaderCircle aria-hidden="true" className="size-4 animate-spin" />
          )}
          점검 시작({total.toLocaleString("ko-KR")}개 URL × 21개 항목)
        </button>
      </div>
    </form>
  );
}
