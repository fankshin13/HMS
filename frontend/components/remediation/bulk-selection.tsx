"use client";

import { LoaderCircle, UserCheck, X } from "lucide-react";
import { useRouter } from "next/navigation";
import {
  type ReactNode,
  createContext,
  useContext,
  useId,
  useRef,
  useState,
} from "react";
import {
  type BulkResult,
  bulkUpdateTasks,
} from "@/app/(shell)/remediation/actions";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { MAX_BULK_TASKS } from "@/lib/remediation/model";

type Selection = {
  selected: Set<string>;
  toggle: (id: string) => void;
};

const SelectionContext = createContext<Selection | null>(null);

/**
 * 조치 과제 일괄 지정: 목록(서버 렌더링)은 그대로 두고, 체크박스와 도구 막대만 선택 상태를 공유한다.
 * selectableIds: 이 쪽에서 고를 수 있는 과제(완료된 과제 제외).
 */
export function BulkSelection({
  selectableIds,
  assignees,
  children,
}: {
  selectableIds: string[];
  assignees: { id: string; name: string }[];
  children: ReactNode;
}) {
  const router = useRouter();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [assignee, setAssignee] = useState("keep");
  const [dueDate, setDueDate] = useState("");
  const [pending, setPending] = useState(false);
  const [result, setResult] = useState<BulkResult | null>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const ids = { assignee: useId(), due: useId() };

  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const allSelected =
    selectableIds.length > 0 && selectableIds.every((id) => selected.has(id));
  const nothingToChange = assignee === "keep" && dueDate === "";
  const assigneeLabel =
    assignee === "keep"
      ? "그대로"
      : assignee === "none"
        ? "지정 해제"
        : (assignees.find((a) => a.id === assignee)?.name ?? "");

  const apply = async () => {
    setPending(true);
    setResult(null);
    try {
      const res = await bulkUpdateTasks({
        taskIds: [...selected],
        assignee,
        dueDate,
      });
      setResult(res);
      if (res.updated > 0) {
        setSelected(new Set());
        router.refresh();
      }
      dialogRef.current?.close();
    } catch {
      setResult({
        ok: false,
        updated: 0,
        failed: 0,
        message: "네트워크 오류로 저장하지 못했습니다. 다시 시도해 주세요.",
      });
    } finally {
      setPending(false);
    }
  };

  return (
    <SelectionContext.Provider value={{ selected, toggle }}>
      <section
        aria-label="일괄 지정"
        className="flex flex-col gap-3 rounded-md border border-border bg-card p-3"
      >
        <div className="flex flex-wrap items-end gap-3">
          <label className="flex min-h-11 items-center gap-2 text-body">
            <input
              type="checkbox"
              className="size-5 accent-primary disabled:cursor-not-allowed disabled:opacity-30"
              checked={allSelected}
              disabled={selectableIds.length === 0}
              onChange={() =>
                setSelected(allSelected ? new Set() : new Set(selectableIds))
              }
            />
            이 쪽 모두 선택 ({selectableIds.length}건)
          </label>
          <div className="flex flex-col gap-1">
            <label htmlFor={ids.assignee} className={labelStyles}>
              담당자
            </label>
            <select
              id={ids.assignee}
              value={assignee}
              onChange={(e) => setAssignee(e.target.value)}
              className={inputStyles}
            >
              <option value="keep">바꾸지 않음</option>
              <option value="none">지정 해제</option>
              {assignees.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
            </select>
          </div>
          <div className="flex flex-col gap-1">
            <label htmlFor={ids.due} className={labelStyles}>
              조치 기한 (비우면 그대로)
            </label>
            <input
              id={ids.due}
              type="date"
              value={dueDate}
              onChange={(e) => setDueDate(e.target.value)}
              className={inputStyles}
            />
          </div>
          <button
            type="button"
            className={buttonStyles.primary}
            aria-haspopup="dialog"
            disabled={
              selected.size === 0 ||
              selected.size > MAX_BULK_TASKS ||
              nothingToChange
            }
            onClick={() => dialogRef.current?.showModal()}
          >
            <UserCheck aria-hidden="true" className="size-4" />
            선택한 {selected.size}건에 적용
          </button>
        </div>
        {result && (
          <p
            role="status"
            className={`text-body ${result.ok ? "text-status-safe" : "text-status-danger"}`}
          >
            {result.message}
          </p>
        )}
      </section>

      {children}

      <dialog
        ref={dialogRef}
        aria-labelledby={titleId}
        className="m-auto w-[calc(100%-2rem)] max-w-lg rounded-md border border-border bg-card p-0 text-foreground backdrop:bg-background/80"
      >
        <div className="flex items-center justify-between border-b border-border px-4 py-2">
          <h2 id={titleId} className="text-h3">
            조치 과제 일괄 지정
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
            선택한 {selected.size}건에 아래 내용을 적용합니다. 과제마다 변경
            이력이 남습니다.
          </p>
          <ul className="text-body text-muted-foreground">
            <li>담당자: {assigneeLabel}</li>
            <li>조치 기한: {dueDate || "그대로"}</li>
          </ul>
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
              onClick={apply}
            >
              {pending && (
                <LoaderCircle
                  aria-hidden="true"
                  className="size-4 motion-safe:animate-spin"
                />
              )}
              적용
            </button>
          </div>
        </div>
      </dialog>
    </SelectionContext.Provider>
  );
}

/** 목록 한 줄의 선택 체크박스(누를 수 있는 영역 44px) */
export function RowCheckbox({ id, label }: { id: string; label: string }) {
  const context = useContext(SelectionContext);
  if (!context) return null;
  return (
    <label className="flex size-11 shrink-0 items-center justify-center">
      <span className="sr-only">{label} 선택</span>
      <input
        type="checkbox"
        className="size-5 accent-primary"
        checked={context.selected.has(id)}
        onChange={() => context.toggle(id)}
      />
    </label>
  );
}
