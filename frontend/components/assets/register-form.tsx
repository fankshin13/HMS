"use client";

import { FileSpreadsheet, LoaderCircle, RotateCcw } from "lucide-react";
import Link from "next/link";
import { type ChangeEvent, useState } from "react";
import { importAssetRegister } from "@/app/(shell)/assets/register/actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import {
  type ImportResult,
  type ParsedRegister,
  REGISTER_FIELDS,
  REGISTER_KINDS,
  type RegisterKind,
  defaultSheet,
  guessKind,
  parseRegisterSheet,
} from "@/lib/asset-register/model";
import {
  type Workbook,
  XLSX_LIMITS,
  readWorkbook,
} from "@/lib/asset-register/xlsx";

type Loaded = {
  fileName: string;
  book: Workbook;
  sheet: string;
  kind: RegisterKind;
  parsed: ParsedRegister | null;
  parseError: string | null;
};

function parseSheet(book: Workbook, sheet: string, kind: RegisterKind) {
  try {
    return {
      parsed: parseRegisterSheet(book.readSheet(sheet), kind),
      parseError: null,
    };
  } catch (error) {
    return {
      parsed: null,
      parseError:
        error instanceof Error ? error.message : "시트를 읽지 못했습니다.",
    };
  }
}

function ResultSummary({ result }: { result: ImportResult }) {
  const verb = result.applied ? "" : "예정";
  return (
    <div className="flex flex-col gap-3">
      <dl className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {[
          [`새로 등록${verb}`, result.inserted],
          [`변경${verb}`, result.updated],
          ["변경 없음", result.unchanged],
          ["건너뜀", result.skipped.length],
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
      {(result.skipped.length > 0 || result.warnings.length > 0) && (
        <div className="max-h-72 overflow-auto rounded-md border border-border">
          <table className="w-full text-left text-body">
            <caption className="sr-only">건너뛴 행과 확인할 행</caption>
            <thead className="bg-card text-caption text-muted-foreground">
              <tr>
                <th scope="col" className="px-3 py-2">
                  행
                </th>
                <th scope="col" className="px-3 py-2">
                  호스트명
                </th>
                <th scope="col" className="px-3 py-2">
                  내용
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {result.skipped.map((s) => (
                <tr key={`s${s.row}`}>
                  <td className="px-3 py-2 tabular-nums">{s.row}</td>
                  <td className="px-3 py-2 font-mono">{s.hostname ?? "-"}</td>
                  <td className="px-3 py-2 text-status-danger">
                    건너뜀: {s.reason}
                  </td>
                </tr>
              ))}
              {result.warnings.map((w, index) => (
                <tr key={`w${w.row}-${index}`}>
                  <td className="px-3 py-2 tabular-nums">{w.row}</td>
                  <td className="px-3 py-2 font-mono">{w.hostname}</td>
                  <td className="px-3 py-2">확인: {w.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/** 자산 대장(엑셀) 선택 → 시트 선택 → 미리보기 → 등록 */
export function AssetRegisterForm() {
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<ImportResult | null>(null);
  const [done, setDone] = useState<ImportResult | null>(null);
  const [busy, setBusy] = useState<"read" | "preview" | "apply" | null>(null);

  const reset = () => {
    setLoaded(null);
    setError(null);
    setPreview(null);
    setDone(null);
  };

  const request = (state: Loaded) =>
    state.parsed
      ? {
          kind: state.kind,
          fileName: state.fileName,
          sheetName: state.sheet,
          rows: state.parsed.rows,
        }
      : null;

  const runPreview = async (state: Loaded) => {
    const body = request(state);
    setPreview(null);
    if (!body || body.rows.length === 0) return;
    setBusy("preview");
    const response = await importAssetRegister(body, false);
    setBusy(null);
    if (response.ok) setPreview(response.result);
    else setError(response.message);
  };

  const onFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    reset();
    if (!file.name.toLowerCase().endsWith(".xlsx")) {
      setError("엑셀(.xlsx) 파일만 올릴 수 있습니다.");
      return;
    }
    if (file.size > XLSX_LIMITS.maxFileBytes) {
      setError("엑셀 파일은 10MB 이하만 올릴 수 있습니다.");
      return;
    }
    setBusy("read");
    try {
      const book = readWorkbook(new Uint8Array(await file.arrayBuffer()));
      const sheet = defaultSheet(book.sheetNames);
      const state: Loaded = {
        fileName: file.name,
        book,
        sheet,
        kind: guessKind(sheet),
        ...parseSheet(book, sheet, guessKind(sheet)),
      };
      setLoaded(state);
      setBusy(null);
      await runPreview(state);
    } catch (e) {
      setBusy(null);
      setError(e instanceof Error ? e.message : "파일을 읽지 못했습니다.");
    }
  };

  const onSheet = async (sheet: string) => {
    if (!loaded) return;
    setError(null);
    const state = {
      ...loaded,
      sheet,
      kind: guessKind(sheet),
      ...parseSheet(loaded.book, sheet, guessKind(sheet)),
    };
    setLoaded(state);
    await runPreview(state);
  };

  const onKind = async (kind: RegisterKind) => {
    if (!loaded) return;
    setError(null);
    const state = {
      ...loaded,
      kind,
      ...parseSheet(loaded.book, loaded.sheet, kind),
    };
    setLoaded(state);
    await runPreview(state);
  };

  const onApply = async () => {
    const body = loaded ? request(loaded) : null;
    if (!body) return;
    setBusy("apply");
    const response = await importAssetRegister(body, true);
    setBusy(null);
    if (response.ok) {
      setDone(response.result);
      setPreview(null);
    } else setError(response.message);
  };

  if (done)
    return (
      <section className="flex flex-col gap-4" aria-live="polite">
        <h2 className="text-h3">등록했습니다</h2>
        <ResultSummary result={done} />
        <div className="flex flex-wrap gap-2">
          <Link href="/assets" className={buttonStyles.primary}>
            자산 목록 보기
          </Link>
          <button
            type="button"
            className={buttonStyles.secondary}
            onClick={reset}
          >
            <RotateCcw aria-hidden="true" className="size-4" />
            다른 파일 등록
          </button>
        </div>
      </section>
    );

  const rows = loaded?.parsed?.rows.length ?? 0;
  return (
    <div className="flex flex-col gap-6">
      <label className="flex flex-col gap-1">
        <span className={labelStyles}>정보자산 목록 엑셀 파일(.xlsx)</span>
        <input
          type="file"
          accept=".xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
          onChange={onFile}
          disabled={busy !== null}
          className="text-body file:mr-3 file:min-h-11 file:rounded-md file:border file:border-muted-foreground file:bg-background file:px-3"
        />
        <span className="text-caption text-muted-foreground">
          파일은 브라우저에서 읽고, 표의 값만 서버로 보냅니다. 파일 자체는
          저장하지 않습니다.
        </span>
      </label>

      {busy === "read" && (
        <p role="status" className="flex items-center gap-2 text-body">
          <LoaderCircle
            aria-hidden="true"
            className="size-4 motion-safe:animate-spin"
          />
          파일을 읽는 중입니다…
        </p>
      )}
      {error && <ErrorAlert>{error}</ErrorAlert>}

      {loaded && (
        <section className="flex flex-col gap-4">
          <div className="flex flex-wrap items-end gap-4">
            <label className="flex min-w-48 flex-col gap-1">
              <span className={labelStyles}>시트</span>
              <select
                value={loaded.sheet}
                onChange={(e) => onSheet(e.target.value)}
                disabled={busy !== null}
                className={inputStyles}
              >
                {loaded.book.sheetNames.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex min-w-32 flex-col gap-1">
              <span className={labelStyles}>대장 종류</span>
              <select
                value={loaded.kind}
                onChange={(e) => {
                  const kind = REGISTER_KINDS.find(
                    (k) => k.value === e.target.value,
                  );
                  if (kind) void onKind(kind.value);
                }}
                disabled={busy !== null}
                className={inputStyles}
              >
                {REGISTER_KINDS.map((k) => (
                  <option key={k.value} value={k.value}>
                    {k.label}
                  </option>
                ))}
              </select>
            </label>
            <p className="text-body text-muted-foreground">
              <FileSpreadsheet
                aria-hidden="true"
                className="mr-1 inline size-4"
              />
              {loaded.fileName}
              {loaded.parsed &&
                ` · 머리글 ${loaded.parsed.headerRow}행 · 데이터 ${rows.toLocaleString("ko-KR")}행`}
            </p>
          </div>
          <p className="text-caption text-muted-foreground">
            {REGISTER_KINDS.find((k) => k.value === loaded.kind)?.hint}
          </p>
          {loaded.parseError && <ErrorAlert>{loaded.parseError}</ErrorAlert>}
          {loaded.parsed && (
            <p className="text-caption text-muted-foreground">
              읽은 열:{" "}
              {REGISTER_FIELDS.filter(
                (f) => loaded.parsed?.columns[f.key] !== undefined,
              )
                .map((f) => f.label)
                .join(", ")}
              {loaded.parsed.missing.length > 0 &&
                ` · 없는 열: ${loaded.parsed.missing.join(", ")}`}
            </p>
          )}
          {loaded.parsed && rows === 0 && (
            <ErrorAlert>이 시트에는 등록할 행이 없습니다.</ErrorAlert>
          )}
          {busy === "preview" && (
            <p role="status" className="flex items-center gap-2 text-body">
              <LoaderCircle
                aria-hidden="true"
                className="size-4 motion-safe:animate-spin"
              />
              기존 자산과 비교하는 중입니다…
            </p>
          )}
          {preview && (
            <section aria-live="polite" className="flex flex-col gap-4">
              <h2 className="text-h3">미리보기 (아직 등록 전)</h2>
              <ResultSummary result={preview} />
              <p className="text-caption text-muted-foreground">
                대장이 기준 정보이므로 기존 자산의 자산번호·용도·위치·부서·
                보안등급·담당자는 대장 값으로 바뀝니다(빈 칸이면 지워짐).
                IP·운영체제·중요도는 빈 칸이면 그대로 둡니다. 라벨·태그는 바꾸지
                않습니다.
              </p>
              <div>
                <button
                  type="button"
                  onClick={onApply}
                  disabled={
                    busy !== null || preview.inserted + preview.updated === 0
                  }
                  className={buttonStyles.primary}
                >
                  {busy === "apply" && (
                    <LoaderCircle
                      aria-hidden="true"
                      className="size-4 motion-safe:animate-spin"
                    />
                  )}
                  {preview.inserted + preview.updated === 0
                    ? "바뀔 내용이 없습니다"
                    : `${(preview.inserted + preview.updated).toLocaleString("ko-KR")}건 등록`}
                </button>
              </div>
            </section>
          )}
        </section>
      )}
    </div>
  );
}
