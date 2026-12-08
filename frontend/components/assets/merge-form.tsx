"use client";

import { LoaderCircle } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { mergeAssets } from "@/app/(shell)/assets/merge/actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import type { MergeAsset, MergeResult } from "@/lib/assets/merge";
import { OS_LABELS, type OsType } from "@/lib/os";

function describe(a: MergeAsset): string {
  const os = OS_LABELS[a.osType as OsType] ?? a.osType;
  const parts = [os, a.ip, a.registered ? "대장 등록" : "대장 미등록"].filter(
    Boolean,
  );
  return `${a.label ? `${a.label} (${a.hostname})` : a.hostname} · ${parts.join(" · ")}`;
}

function AssetSelect({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: MergeAsset[];
}) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className={labelStyles}>
        {label}
      </label>
      <select
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className={inputStyles}
      >
        <option value="">선택하세요</option>
        {options.map((a) => (
          <option key={a.id} value={a.id}>
            {describe(a)}
          </option>
        ))}
      </select>
    </div>
  );
}

/** 없어질 자산·남길 자산 선택 → 미리보기 → 합치기 */
export function AssetMergeForm({
  assets,
  candidates,
}: {
  assets: MergeAsset[];
  candidates: MergeAsset[][];
}) {
  const filterId = useId();
  const confirmId = useId();
  const [query, setQuery] = useState("");
  const [sourceId, setSourceId] = useState("");
  const [targetId, setTargetId] = useState("");
  const [preview, setPreview] = useState<MergeResult | null>(null);
  const [done, setDone] = useState<MergeResult | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"preview" | "apply" | null>(null);

  const byId = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);
  const source = byId.get(sourceId);
  const target = byId.get(targetId);
  const q = query.trim().toLowerCase();
  const matches = (a: MergeAsset) =>
    !q ||
    a.hostname.toLowerCase().includes(q) ||
    (a.label ?? "").toLowerCase().includes(q) ||
    (a.ip ?? "").includes(q);
  // 고른 자산은 필터와 상관없이 목록에 남긴다
  const sourceOptions = assets.filter(
    (a) => a.id === sourceId || (a.id !== targetId && matches(a)),
  );
  const targetOptions = assets.filter(
    (a) =>
      a.id === targetId ||
      (a.id !== sourceId &&
        (!source || a.osType === source.osType) &&
        matches(a)),
  );

  const choose = (nextSource: string, nextTarget: string) => {
    setSourceId(nextSource);
    setTargetId(nextTarget);
    setPreview(null);
    setDone(null);
    setConfirmed(false);
    setError(null);
  };

  const run = async (apply: boolean) => {
    setBusy(apply ? "apply" : "preview");
    setError(null);
    const res = await mergeAssets({ sourceId, targetId }, apply);
    setBusy(null);
    if (!res.ok) {
      setError(res.message);
      return;
    }
    if (apply) {
      setDone(res.result);
      setPreview(null);
      setSourceId("");
      setTargetId("");
      setConfirmed(false);
    } else setPreview(res.result);
  };

  const sameKind = !source || !target || source.osType === target.osType;
  const ready = Boolean(source && target && sameKind);

  return (
    <div className="flex flex-col gap-6">
      {candidates.length > 0 && (
        <section className="flex flex-col gap-2" aria-label="같은 IP 후보">
          <h2 className="text-h3">같은 IP를 쓰는 자산</h2>
          <p className="text-caption text-muted-foreground">
            같은 종류에 IP가 같은 자산입니다. 같은 서버인지 확인한 뒤 고르세요.
            대장에 등록된 자산을 남길 자산으로 먼저 채웁니다.
          </p>
          <ul className="divide-y divide-border rounded-md border border-border">
            {candidates.map((group) => {
              const [keep, ...rest] = group;
              if (!keep) return null;
              return (
                <li
                  key={group.map((a) => a.id).join()}
                  className="flex flex-wrap items-center justify-between gap-2 p-3"
                >
                  <span className="min-w-0 text-body">
                    <span className="font-mono">{keep.ip}</span> ·{" "}
                    {group.map((a) => a.hostname).join(", ")}
                  </span>
                  {rest.map((other) => (
                    <button
                      key={other.id}
                      type="button"
                      className={buttonStyles.secondary}
                      onClick={() => choose(other.id, keep.id)}
                    >
                      {other.hostname} → {keep.hostname}
                    </button>
                  ))}
                </li>
              );
            })}
          </ul>
        </section>
      )}

      <section className="flex flex-col gap-4" aria-label="합칠 자산 선택">
        <div className="flex flex-col gap-1">
          <label htmlFor={filterId} className={labelStyles}>
            목록 거르기(호스트명·표시 이름·IP)
          </label>
          <input
            id={filterId}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className={inputStyles}
            maxLength={100}
          />
        </div>
        <AssetSelect
          label="없어질 자산"
          value={sourceId}
          onChange={(v) => choose(v, targetId)}
          options={sourceOptions}
        />
        <AssetSelect
          label="남길 자산"
          value={targetId}
          onChange={(v) => choose(sourceId, v)}
          options={targetOptions}
        />
        {!sameKind && (
          <ErrorAlert>같은 종류의 자산끼리만 합칠 수 있습니다.</ErrorAlert>
        )}
        <button
          type="button"
          className={`${buttonStyles.secondary} self-start`}
          disabled={!ready || busy !== null}
          onClick={() => run(false)}
        >
          {busy === "preview" && (
            <LoaderCircle aria-hidden="true" className="size-4 animate-spin" />
          )}
          미리보기
        </button>
      </section>

      {error && <ErrorAlert>{error}</ErrorAlert>}

      {preview && (
        <section
          className="flex flex-col gap-3 rounded-md border border-border p-4"
          aria-label="합치기 미리보기"
        >
          <h2 className="text-h3">
            <span className="font-mono">{preview.source_hostname}</span> →{" "}
            <span className="font-mono">{preview.target_hostname}</span>
          </h2>
          <dl className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {[
              ["옮길 진단 결과", preview.results_moved],
              ["옮길 원본 로그", preview.logs_moved],
              ["옮길 조치 과제", preview.tasks_moved],
              ["통합될 조치 과제", preview.tasks_merged],
            ].map(([label, value]) => (
              <div
                key={label}
                className="rounded-md border border-border bg-card p-3"
              >
                <dt className="text-caption text-muted-foreground">{label}</dt>
                <dd className="text-h3">
                  {Number(value).toLocaleString("ko-KR")}건
                </dd>
              </div>
            ))}
          </dl>
          <p className="text-body text-muted-foreground">
            남길 자산의 빈 정보(IP·사용부서·자산번호 등)는 없어질 자산 값으로
            채우고, 중요도는 남길 자산 값을 유지합니다. 합친 뒤{" "}
            <span className="font-mono">{preview.source_hostname}</span> 은 자산
            목록에서 사라지며 되돌릴 수 없습니다.
          </p>
          <div className="flex items-center gap-2">
            <input
              id={confirmId}
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              className="size-5"
            />
            <label htmlFor={confirmId} className="text-body">
              두 자산이 같은 자산임을 확인했습니다
            </label>
          </div>
          <button
            type="button"
            className={`${buttonStyles.primary} self-start`}
            disabled={!confirmed || busy !== null}
            onClick={() => run(true)}
          >
            {busy === "apply" && (
              <LoaderCircle
                aria-hidden="true"
                className="size-4 animate-spin"
              />
            )}
            합치기
          </button>
        </section>
      )}

      {done && (
        <p role="status" className="text-body text-status-safe">
          <span className="font-mono">{done.source_hostname}</span> 을{" "}
          <span className="font-mono">{done.target_hostname}</span> 으로
          합쳤습니다. 진단 결과 {done.results_moved}건 · 조치 과제 이동{" "}
          {done.tasks_moved}건 · 통합 {done.tasks_merged}건.
        </p>
      )}
    </div>
  );
}
