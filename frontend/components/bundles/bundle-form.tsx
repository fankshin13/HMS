"use client";

import { LoaderCircle, Search } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useState, useTransition } from "react";
import { saveBundle } from "@/app/(shell)/assessments/bundles/actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import {
  type BundleRunOption,
  MAX_BUNDLE_RUNS,
  MAX_PERIOD_DAYS,
} from "@/lib/bundles/bundles";

/**
 * 진단 묶음 만들기·고치기. ① 기간을 정해 조회하면(주소가 바뀌어 서버가 다시 읽는다)
 * ② 그 기간에 분석이 끝난 진단 차수가 나오고, 골라서 저장한다.
 */
export function BundleForm({
  bundleId,
  initialTitle,
  period,
  runs,
  initialSelected,
  basePath,
}: {
  bundleId: string | null;
  initialTitle: string;
  period: { start: string; end: string };
  runs: BundleRunOption[];
  /** null 이면 기간 안의 차수를 모두 고른 상태로 시작 */
  initialSelected: string[] | null;
  basePath: string;
}) {
  const router = useRouter();
  const ids = useId();
  const [title, setTitle] = useState(initialTitle);
  const [start, setStart] = useState(period.start);
  const [end, setEnd] = useState(period.end);
  const [selected, setSelected] = useState<Set<string>>(
    () =>
      new Set(
        initialSelected
          ? runs.filter((r) => initialSelected.includes(r.id)).map((r) => r.id)
          : runs.map((r) => r.id),
      ),
  );
  const [error, setError] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();
  const periodChanged = start !== period.start || end !== period.end;
  const allSelected = runs.length > 0 && selected.size === runs.length;

  const search = () => {
    const params = new URLSearchParams({ start, end });
    router.push(`${basePath}?${params.toString()}`);
  };

  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const submit = () => {
    setError(null);
    if (periodChanged) {
      setError("기간을 바꿨다면 먼저 [차수 조회]를 눌러 주세요.");
      return;
    }
    startTransition(async () => {
      const result = await saveBundle({
        bundleId,
        title,
        periodStart: period.start,
        periodEnd: period.end,
        runIds: [...selected],
      });
      if (!result.ok) {
        setError(result.message);
        return;
      }
      router.push(`/assessments/bundles/${result.id}`);
      router.refresh();
    });
  };

  return (
    <form
      className="flex flex-col gap-6"
      onSubmit={(event) => {
        event.preventDefault();
        submit();
      }}
    >
      <div className="flex flex-col gap-2">
        <label htmlFor={`${ids}-title`} className={labelStyles}>
          묶음 이름
        </label>
        <input
          id={`${ids}-title`}
          className={inputStyles}
          value={title}
          maxLength={200}
          required
          placeholder="예: 2026년 12월 서버 정기 진단"
          onChange={(e) => setTitle(e.target.value)}
        />
      </div>

      <fieldset className="flex flex-col gap-2">
        <legend className={labelStyles}>
          기간 (진단 차수 등록일 기준, 최대 {MAX_PERIOD_DAYS}일)
        </legend>
        <div className="flex flex-wrap items-end gap-2">
          <label className="flex flex-col gap-1">
            <span className="text-caption text-muted-foreground">시작일</span>
            <input
              type="date"
              className={inputStyles}
              value={start}
              max={end}
              required
              onChange={(e) => setStart(e.target.value)}
            />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-caption text-muted-foreground">종료일</span>
            <input
              type="date"
              className={inputStyles}
              value={end}
              min={start}
              required
              onChange={(e) => setEnd(e.target.value)}
            />
          </label>
          <button
            type="button"
            className={buttonStyles.secondary}
            onClick={search}
          >
            <Search aria-hidden="true" className="size-4" />
            차수 조회
          </button>
        </div>
      </fieldset>

      <fieldset className="flex flex-col gap-2">
        <legend className={labelStyles}>
          묶을 진단 차수 ({selected.size.toLocaleString("ko-KR")} /{" "}
          {runs.length.toLocaleString("ko-KR")}개 선택)
        </legend>
        <p className="text-caption text-muted-foreground">
          분석이 끝난 차수만 나옵니다. 같은 서버가 여러 차수에 있으면 가장
          나중에 등록된 차수의 결과만 씁니다. 최대 {MAX_BUNDLE_RUNS}개.
        </p>
        {runs.length === 0 ? (
          <p className="rounded-md border border-border px-3 py-4 text-body text-muted-foreground">
            이 기간에 분석이 끝난 진단 차수가 없습니다.
          </p>
        ) : (
          <div className="overflow-x-auto rounded-md border border-border">
            <table className="w-full text-body">
              <thead className="bg-card text-left text-caption text-muted-foreground">
                <tr>
                  <th scope="col" className="w-12 px-3 py-2">
                    <input
                      type="checkbox"
                      aria-label="모두 선택"
                      className="size-5"
                      checked={allSelected}
                      onChange={() =>
                        setSelected(
                          allSelected
                            ? new Set()
                            : new Set(runs.map((r) => r.id)),
                        )
                      }
                    />
                  </th>
                  <th scope="col" className="px-3 py-2">
                    진단 차수
                  </th>
                  <th scope="col" className="px-3 py-2 whitespace-nowrap">
                    등록일
                  </th>
                  <th scope="col" className="px-3 py-2 text-right">
                    서버
                  </th>
                  <th scope="col" className="px-3 py-2 text-right">
                    취약
                  </th>
                </tr>
              </thead>
              <tbody>
                {runs.map((run) => (
                  <tr key={run.id} className="border-t border-border">
                    <td className="px-3 py-2">
                      <input
                        id={`${ids}-${run.id}`}
                        type="checkbox"
                        className="size-5"
                        checked={selected.has(run.id)}
                        onChange={() => toggle(run.id)}
                      />
                    </td>
                    <td className="px-3 py-2">
                      <label htmlFor={`${ids}-${run.id}`}>{run.title}</label>
                    </td>
                    <td className="px-3 py-2 whitespace-nowrap text-muted-foreground">
                      {run.createdLabel}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {run.totalAssets.toLocaleString("ko-KR")}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {run.vulnerable.toLocaleString("ko-KR")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </fieldset>

      {error && <ErrorAlert>{error}</ErrorAlert>}
      <div className="flex gap-2">
        <button
          type="submit"
          className={buttonStyles.primary}
          disabled={
            pending ||
            selected.size === 0 ||
            selected.size > MAX_BUNDLE_RUNS ||
            title.trim() === ""
          }
        >
          {pending && (
            <LoaderCircle
              aria-hidden="true"
              className="size-4 motion-safe:animate-spin"
            />
          )}
          {bundleId ? "묶음 저장" : "묶음 만들기"}
        </button>
      </div>
    </form>
  );
}
