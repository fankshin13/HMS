"use client";

import { X } from "lucide-react";
import { type ReactNode, type RefObject, useId } from "react";

export function Dialog({
  dialogRef,
  title,
  children,
}: {
  dialogRef: RefObject<HTMLDialogElement | null>;
  title: string;
  children: ReactNode;
}) {
  const titleId = useId();
  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      className="m-auto w-[calc(100%-2rem)] max-w-md rounded-md border border-border bg-card p-0 text-foreground backdrop:bg-background/80"
    >
      <div className="flex items-center justify-between border-b border-border px-4 py-2">
        <h2 id={titleId} className="text-h3">
          {title}
        </h2>
        <button
          type="button"
          className="inline-flex size-11 items-center justify-center rounded-md hover:bg-border"
          aria-label="닫기"
          onClick={() => dialogRef.current?.close()}
        >
          <X aria-hidden="true" className="size-5" />
        </button>
      </div>
      <div className="max-h-[80dvh] overflow-y-auto p-4">{children}</div>
    </dialog>
  );
}
