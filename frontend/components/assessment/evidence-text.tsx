"use client";

import { useState } from "react";

// 이 줄 수를 넘으면 '전체 펼치기' 버튼을 보여 준다(접힌 상태는 높이 제한 + 스크롤)
const COLLAPSE_LINES = 15;

/** 스크립트 출력 원문. 길면 접어 두고 버튼으로 전체를 펼친다. */
export function EvidenceText({ id, text }: { id: string; text: string }) {
  const [open, setOpen] = useState(false);
  const lineCount = text.split("\n").length;
  const preId = `evidence-${id}`;
  return (
    <div className="flex flex-col gap-1">
      {lineCount > COLLAPSE_LINES && (
        <button
          type="button"
          aria-expanded={open}
          aria-controls={preId}
          onClick={() => setOpen((v) => !v)}
          className="inline-flex min-h-8 items-center self-end rounded-sm border border-border px-2 text-caption hover:bg-card"
        >
          {open ? "접기" : `전체 ${lineCount}줄 펼치기`}
        </button>
      )}
      <pre
        id={preId}
        className={`overflow-auto rounded-md bg-background p-3 font-mono text-caption whitespace-pre ${open ? "" : "max-h-64"}`}
      >
        {text}
      </pre>
    </div>
  );
}
