"use client";

import { Copy, LoaderCircle, Plus } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useState, useTransition } from "react";
import {
  createScanRunner,
  revokeScanRunner,
} from "@/app/(shell)/settings/scan-runners/actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";

export type RunnerRow = {
  id: string;
  name: string;
  createdLabel: string;
  lastSeenLabel: string | null;
  revokedLabel: string | null;
};

/** 실행기 등록(토큰 1회 표시)·목록·폐기 */
export function ScanRunnersForm({ runners }: { runners: RunnerRow[] }) {
  const router = useRouter();
  const nameId = useId();
  const [name, setName] = useState("");
  const [token, setToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();

  const create = () =>
    startTransition(async () => {
      setError(null);
      setCopied(false);
      const result = await createScanRunner(name);
      if (!result.ok) {
        setError(result.message);
        return;
      }
      setToken(result.value.token);
      setName("");
      router.refresh();
    });

  const revoke = (row: RunnerRow) => {
    if (
      !window.confirm(
        `'${row.name}' 실행기를 폐기할까요? 이 토큰으로는 더 이상 스캔할 수 없고, 실행 중인 스캔은 실패로 끝납니다.`,
      )
    )
      return;
    startTransition(async () => {
      setError(null);
      const result = await revokeScanRunner(row.id);
      if (!result.ok) setError(result.message);
      router.refresh();
    });
  };

  const copy = async () => {
    if (!token) return;
    try {
      await navigator.clipboard.writeText(token);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <form
        className="flex flex-col gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          create();
        }}
      >
        <label htmlFor={nameId} className={labelStyles}>
          실행기 이름(예: 보안팀 점검 PC)
        </label>
        <div className="flex flex-wrap gap-2">
          <input
            id={nameId}
            className={`${inputStyles} max-w-sm flex-1`}
            maxLength={100}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <button
            type="submit"
            className={buttonStyles.primary}
            disabled={pending || name.trim() === ""}
          >
            {pending ? (
              <LoaderCircle
                aria-hidden="true"
                className="size-4 animate-spin"
              />
            ) : (
              <Plus aria-hidden="true" className="size-4" />
            )}
            등록하고 토큰 받기
          </button>
        </div>
      </form>

      {error && <ErrorAlert>{error}</ErrorAlert>}

      {token && (
        <section
          aria-labelledby={`${nameId}-token`}
          className="flex flex-col gap-2 rounded-md border border-border bg-card p-3"
        >
          <h2 id={`${nameId}-token`} className="font-semibold">
            실행기 토큰(지금 한 번만 보입니다)
          </h2>
          <p className="text-body text-muted-foreground">
            점검용 PC 의 환경 변수 HMS_RUNNER_TOKEN 에 넣으세요. 메일·메신저로
            보내거나 저장소에 올리지 마세요. 잃어버리면 폐기하고 새로
            등록합니다.
          </p>
          <code className="break-all rounded-md border border-border bg-background p-2 font-mono text-caption">
            {token}
          </code>
          <div className="flex gap-2">
            <button
              type="button"
              className={buttonStyles.secondary}
              onClick={() => void copy()}
            >
              <Copy aria-hidden="true" className="size-4" />
              {copied ? "복사했습니다" : "복사"}
            </button>
            <button
              type="button"
              className={buttonStyles.secondary}
              onClick={() => setToken(null)}
            >
              닫기
            </button>
          </div>
        </section>
      )}

      {runners.length === 0 ? (
        <p className="text-body text-muted-foreground">
          등록한 실행기가 없습니다.
        </p>
      ) : (
        <table className="w-full text-body">
          <caption className="sr-only">스캔 실행기 목록</caption>
          <thead>
            <tr className="border-b border-border text-left text-caption text-muted-foreground">
              <th scope="col" className="py-2 pr-3">
                이름
              </th>
              <th scope="col" className="py-2 pr-3">
                등록
              </th>
              <th scope="col" className="py-2 pr-3">
                마지막 접속
              </th>
              <th scope="col" className="py-2">
                상태
              </th>
            </tr>
          </thead>
          <tbody>
            {runners.map((r) => (
              <tr key={r.id} className="border-b border-border">
                <td className="py-2 pr-3 break-all">{r.name}</td>
                <td className="py-2 pr-3">{r.createdLabel}</td>
                <td className="py-2 pr-3">{r.lastSeenLabel ?? "-"}</td>
                <td className="py-2">
                  {r.revokedLabel ? (
                    <span className="text-muted-foreground">
                      폐기({r.revokedLabel})
                    </span>
                  ) : (
                    <button
                      type="button"
                      className={buttonStyles.secondary}
                      disabled={pending}
                      onClick={() => revoke(r)}
                    >
                      폐기
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
