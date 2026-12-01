"use client";

import { Download, LoaderCircle, Paperclip } from "lucide-react";
import { useRouter } from "next/navigation";
import { useActionState, useId, useState } from "react";
import {
  type VoidState,
  voidEvidence,
} from "@/app/(shell)/remediation/evidence-actions";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { EVIDENCE_LIMITS, formatBytes } from "@/lib/remediation/evidence";

export type EvidenceView = {
  id: string;
  fileName: string | null;
  contentType: string | null;
  sizeBytes: number | null;
  note: string | null;
  uploader: string;
  createdAt: string;
  voidedAt: string | null;
  voidedBy: string | null;
  voidReason: string | null;
  canVoid: boolean;
};

const initialVoid: VoidState = { status: "idle", message: "" };

function VoidForm({ evidenceId, name }: { evidenceId: string; name: string }) {
  const [state, action, pending] = useActionState(voidEvidence, initialVoid);
  const id = useId();
  return (
    <details className="text-caption">
      <summary className="inline-flex min-h-11 cursor-pointer items-center text-muted-foreground">
        무효 처리
      </summary>
      <form action={action} className="mt-1 flex flex-col gap-2">
        <input type="hidden" name="evidenceId" value={evidenceId} />
        <label htmlFor={id} className={labelStyles}>
          {name} 무효 사유
        </label>
        <input
          id={id}
          name="reason"
          required
          minLength={EVIDENCE_LIMITS.minVoidReason}
          maxLength={EVIDENCE_LIMITS.maxVoidReason}
          placeholder="예: 다른 서버의 캡처를 잘못 올림"
          className={inputStyles}
        />
        <p className="text-muted-foreground">
          파일과 기록은 지워지지 않고 &lsquo;무효&rsquo;로 표시됩니다.
        </p>
        <button
          type="submit"
          className={`${buttonStyles.secondary} self-start`}
          disabled={pending}
        >
          무효로 표시
        </button>
        <p
          role="status"
          aria-live="polite"
          className={
            state.status === "error" ? "text-status-danger" : "text-status-safe"
          }
        >
          {state.message}
        </p>
      </form>
    </details>
  );
}

/** 조치 과제의 증빙 목록과 올리기(파일 또는 설명). */
export function EvidencePanel({
  taskId,
  label,
  items,
  canUpload,
}: {
  taskId: string;
  label: string;
  items: EvidenceView[];
  canUpload: boolean;
}) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(
    null,
  );
  const ids = { file: useId(), note: useId() };
  const activeFiles = items.filter((e) => e.fileName && !e.voidedAt).length;

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const file = data.get("file");
    if (file instanceof File && file.size > EVIDENCE_LIMITS.maxBytes) {
      setMessage({ ok: false, text: "증빙 파일은 10MB 이하여야 합니다." });
      return;
    }
    setPending(true);
    setMessage(null);
    try {
      const response = await fetch(`/api/remediation/${taskId}/evidence`, {
        method: "POST",
        body: data,
      });
      if (!response.ok) {
        const body: unknown = await response.json().catch(() => null);
        const text =
          typeof body === "object" &&
          body !== null &&
          "error" in body &&
          typeof body.error === "object" &&
          body.error !== null &&
          "message" in body.error &&
          typeof body.error.message === "string"
            ? body.error.message
            : "증빙을 등록하지 못했습니다.";
        setMessage({ ok: false, text });
        return;
      }
      form.reset();
      setMessage({ ok: true, text: "증빙을 등록했습니다." });
      router.refresh();
    } catch {
      setMessage({ ok: false, text: "네트워크 오류로 등록하지 못했습니다." });
    } finally {
      setPending(false);
    }
  }

  return (
    <section aria-label={`${label} 조치 증빙`} className="flex flex-col gap-3">
      {items.length === 0 ? (
        <p className="text-body text-muted-foreground">
          등록된 증빙이 없습니다.
        </p>
      ) : (
        <ul className="flex flex-col gap-2">
          {items.map((e) => (
            <li
              key={e.id}
              className={`flex flex-col gap-1 rounded-md border border-border p-2 text-body ${e.voidedAt ? "opacity-70" : ""}`}
            >
              <div className="flex flex-wrap items-center gap-2">
                {e.fileName ? (
                  <a
                    href={`/api/remediation/evidence/${e.id}`}
                    className={`${buttonStyles.secondary} max-w-full`}
                    aria-label={`${e.fileName} 내려받기`}
                  >
                    <Download aria-hidden="true" className="size-4 shrink-0" />
                    <span
                      className={`truncate ${e.voidedAt ? "line-through" : ""}`}
                    >
                      {e.fileName}
                    </span>
                  </a>
                ) : (
                  <span className="font-medium">설명</span>
                )}
                {e.sizeBytes !== null && (
                  <span className="text-caption text-muted-foreground">
                    {formatBytes(e.sizeBytes)}
                  </span>
                )}
                {e.voidedAt && (
                  <span className="rounded border border-status-danger px-1 text-caption text-status-danger">
                    무효
                  </span>
                )}
              </div>
              {e.note && (
                <p
                  className={`whitespace-pre-wrap ${e.voidedAt ? "line-through" : ""}`}
                >
                  {e.note}
                </p>
              )}
              <p className="text-caption text-muted-foreground">
                {e.uploader} · {e.createdAt}
                {e.voidedAt &&
                  ` · 무효 처리 ${e.voidedBy ?? ""} ${e.voidedAt} · 사유: ${e.voidReason ?? ""}`}
              </p>
              {e.canVoid && !e.voidedAt && (
                <VoidForm evidenceId={e.id} name={e.fileName ?? "설명"} />
              )}
            </li>
          ))}
        </ul>
      )}
      {canUpload && (
        <form
          onSubmit={submit}
          aria-label={`${label} 증빙 올리기`}
          className="flex flex-col gap-2 rounded-md border border-dashed border-muted-foreground p-3"
        >
          <p className="flex items-center gap-1 font-medium">
            <Paperclip aria-hidden="true" className="size-4" />
            증빙 올리기
          </p>
          <label htmlFor={ids.file} className={labelStyles}>
            파일 (선택, {activeFiles}/{EVIDENCE_LIMITS.maxActiveFiles})
          </label>
          <input
            id={ids.file}
            type="file"
            name="file"
            accept="image/png,image/jpeg,application/pdf,text/plain,.txt"
            disabled={activeFiles >= EVIDENCE_LIMITS.maxActiveFiles}
            className="text-body"
          />
          <label htmlFor={ids.note} className={labelStyles}>
            조치 내용 설명 (파일이 없으면 5자 이상)
          </label>
          <textarea
            id={ids.note}
            name="note"
            rows={2}
            maxLength={EVIDENCE_LIMITS.maxNoteLength}
            placeholder="예: /etc/ssh/sshd_config 에서 PermitRootLogin no 설정 후 sshd 재시작"
            className={`${inputStyles} py-2`}
          />
          <p className="text-caption text-muted-foreground">
            PNG·JPEG·PDF·TXT, 10MB 이하. 올린 증빙은 지울 수 없고 3년 이상
            보관됩니다(잘못 올린 것은 무효 처리). 비밀번호·개인정보가 보이지
            않게 가려 주세요.
          </p>
          <button
            type="submit"
            className={`${buttonStyles.primary} self-start`}
            disabled={pending}
          >
            {pending && (
              <LoaderCircle
                aria-hidden="true"
                className="size-4 motion-safe:animate-spin"
              />
            )}
            증빙 등록
          </button>
          <p
            role="status"
            aria-live="polite"
            className={`text-body ${message?.ok === false ? "text-status-danger" : "text-status-safe"}`}
          >
            {message?.text}
          </p>
        </form>
      )}
    </section>
  );
}
