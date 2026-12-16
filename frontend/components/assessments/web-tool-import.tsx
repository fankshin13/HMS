"use client";

import { FileUp, LoaderCircle } from "lucide-react";
import { useRouter } from "next/navigation";
import { useId, useMemo, useState, useTransition } from "react";
import { importWebToolFindings } from "@/app/(shell)/assessments/web-actions";
import { ErrorAlert } from "@/components/common/alert";
import { buttonStyles } from "@/components/common/button-styles";
import { labelStyles } from "@/components/common/form-styles";
import {
  IMPORT_LIMITS,
  type ImportTarget,
  buildImportPlan,
} from "@/lib/assessments/web-import/build";
import { WEB_ITEM_NAMES } from "@/lib/assessments/web-import/map";
import {
  MAX_REPORT_BYTES,
  TOOL_LABELS,
  type ToolReport,
  parseToolReport,
} from "@/lib/assessments/web-import/parse";
import { ToolReportError } from "@/lib/assessments/web-import/xml";

type Loaded = {
  report: ToolReport;
  fileName: string;
  sha256: string;
};

async function sha256Hex(bytes: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

const n = (value: number) => value.toLocaleString("ko-KR");

/**
 * Burp Suite·OWASP ZAP 결과(XML)를 브라우저에서 읽어 판정 초안을 채운다.
 * 원본 파일은 서버로 보내지 않는다. 가져온 항목은 '도구 초안 — 확인 필요'이며, 담당자가 확인·저장해야 판정이 된다.
 */
export function WebToolImport({
  runId,
  targets,
}: {
  runId: string;
  targets: ImportTarget[];
}) {
  const router = useRouter();
  const inputId = useId();
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [includeInfo, setIncludeInfo] = useState(false);
  const [reading, setReading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();

  const plan = useMemo(
    () =>
      loaded ? buildImportPlan(loaded.report, targets, { includeInfo }) : null,
    [loaded, targets, includeInfo],
  );

  const read = async (file: File) => {
    setError(null);
    setDone(null);
    setLoaded(null);
    if (file.size > MAX_REPORT_BYTES) {
      setError(
        "결과 파일은 50MB 이하여야 합니다. 대상별로 나눠 내보내 주세요.",
      );
      return;
    }
    setReading(true);
    try {
      const bytes = await file.arrayBuffer();
      const text = new TextDecoder("utf-8").decode(bytes);
      const report = parseToolReport(text);
      setLoaded({
        report,
        fileName: file.name.slice(0, 255),
        sha256: await sha256Hex(bytes),
      });
    } catch (e) {
      setError(
        e instanceof ToolReportError
          ? e.message
          : "결과 파일을 읽지 못했습니다. XML 형식인지 확인해 주세요.",
      );
    } finally {
      setReading(false);
    }
  };

  const submit = () => {
    if (!loaded || !plan || plan.items.length === 0) return;
    const payload = {
      runId,
      tool: loaded.report.tool,
      toolVersion: loaded.report.version.slice(0, 100),
      fileName: loaded.fileName,
      fileSha256: loaded.sha256,
      stats: plan.stats,
      items: plan.items,
    };
    if (
      new TextEncoder().encode(JSON.stringify(payload)).length >
      IMPORT_LIMITS.maxPayloadBytes
    ) {
      setError(
        "가져올 결과가 너무 많습니다. 도구에서 대상 URL 별로 나눠 내보낸 뒤 차례로 올려 주세요.",
      );
      return;
    }
    startTransition(async () => {
      setError(null);
      const result = await importWebToolFindings(payload);
      if (!result.ok) {
        setError(result.message);
        return;
      }
      const { drafted, skippedJudged } = result.value;
      setDone(
        `${n(drafted)}개 항목에 도구 초안을 채웠습니다.` +
          (skippedJudged > 0
            ? ` 이미 판정한 ${n(skippedJudged)}개 항목은 그대로 두었습니다.`
            : "") +
          " 항목마다 내용을 확인하고 저장해야 판정이 끝납니다.",
      );
      setLoaded(null);
      router.refresh();
    });
  };

  const byCode = new Map<string, number>();
  for (const item of plan?.items ?? [])
    byCode.set(item.item_code, (byCode.get(item.item_code) ?? 0) + 1);

  return (
    <details className="mb-6 rounded-md border border-border">
      <summary className="flex min-h-11 cursor-pointer items-center gap-2 px-3 py-2 font-medium">
        <FileUp aria-hidden="true" className="size-4" />
        도구 결과 가져오기(Burp Suite·OWASP ZAP XML)
      </summary>
      <div className="flex flex-col gap-3 border-t border-border bg-card p-3 text-body">
        <ul className="list-disc pl-5 text-muted-foreground">
          <li>
            OWASP ZAP(무료): 메뉴 Report → &lsquo;Generate Report…&rsquo; 에서
            템플릿을 &lsquo;Traditional XML Report&rsquo; 로 골라 만든 파일을
            올려 주세요. 점검용 PC 실행기가 저장한 hms-unsent-*.xml 도 같은
            형식입니다.
          </li>
          <li>
            Burp Suite: Target → Site map 의 Issues 에서 이슈를 선택하고 오른쪽
            클릭 &lsquo;Report selected issues&rsquo; → 형식 XML 로 내보냅니다.
            이슈 목록·보고서 내보내기는 <strong>Professional 판에만</strong>{" "}
            있어 무료 Community 판에서는 쓸 수 없습니다(ZAP 을 사용하세요).
          </li>
          <li>
            파일은 이 브라우저에서만 읽고, 항목·URL·파라미터·이슈 이름만
            저장합니다(요청·응답 원문은 저장하지 않음).
          </li>
          <li>
            가져온 항목은 &lsquo;도구 초안 — 확인 필요&rsquo;로 표시됩니다.
            도구가 찾지 못한 항목은 양호가 아니라 미점검으로 남습니다.
          </li>
        </ul>
        <div className="flex flex-col gap-1">
          <label htmlFor={inputId} className={labelStyles}>
            결과 파일(.xml, 50MB 이하)
          </label>
          <input
            id={inputId}
            type="file"
            accept=".xml,application/xml,text/xml"
            className="min-h-11 text-body"
            disabled={reading || pending}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void read(file);
              e.target.value = "";
            }}
          />
        </div>
        {reading && (
          <p role="status" className="inline-flex items-center gap-2">
            <LoaderCircle aria-hidden="true" className="size-4 animate-spin" />
            파일을 읽는 중입니다…
          </p>
        )}
        {error && <ErrorAlert>{error}</ErrorAlert>}
        {done && (
          <p role="status" className="font-medium">
            {done}
          </p>
        )}

        {loaded && plan && (
          <div className="flex flex-col gap-3">
            <p>
              <strong>{TOOL_LABELS[loaded.report.tool]}</strong>
              {loaded.report.version && ` ${loaded.report.version}`} ·{" "}
              {loaded.fileName}
            </p>
            <dl className="grid grid-cols-2 gap-x-4 gap-y-1 sm:grid-cols-5">
              <Stat label="전체 이슈" value={plan.stats.total} />
              <Stat label="항목 대응" value={plan.stats.mapped} />
              <Stat label="대응 항목 없음" value={plan.stats.unmapped} />
              <Stat label="대상 URL 아님" value={plan.stats.out_of_scope} />
              <Stat label="제외(참고·오탐)" value={plan.stats.filtered} />
            </dl>
            <label className="inline-flex min-h-11 items-center gap-2">
              <input
                type="checkbox"
                className="size-4"
                checked={includeInfo}
                onChange={(e) => setIncludeInfo(e.target.checked)}
              />
              참고(Information) 등급도 포함
            </label>

            {byCode.size > 0 && (
              <div>
                <p className={labelStyles}>초안을 채울 항목(URL 수)</p>
                <ul className="mt-1 flex flex-wrap gap-2">
                  {[...byCode.entries()]
                    .sort(([a], [b]) => a.localeCompare(b))
                    .map(([code, count]) => (
                      <li
                        key={code}
                        className="rounded-md border border-border px-2 py-1"
                      >
                        <span className="font-mono">{code}</span>{" "}
                        {WEB_ITEM_NAMES[code]} · {n(count)}
                      </li>
                    ))}
                </ul>
              </div>
            )}
            {plan.unmappedNames.length > 0 && (
              <ListBlock
                title="대응 항목이 없어 가져오지 않는 이슈(직접 확인)"
                rows={plan.unmappedNames.map(
                  (u) => `${u.name} · ${n(u.count)}건`,
                )}
              />
            )}
            {plan.outOfScopeHosts.length > 0 && (
              <ListBlock
                title="이 차수의 대상 URL 이 아니어서 건너뛰는 주소"
                rows={plan.outOfScopeHosts.map(
                  (h) => `${h.host} · ${n(h.count)}건`,
                )}
              />
            )}

            <div className="flex justify-end gap-2">
              <button
                type="button"
                className={buttonStyles.secondary}
                disabled={pending}
                onClick={() => setLoaded(null)}
              >
                취소
              </button>
              <button
                type="button"
                className={buttonStyles.primary}
                disabled={pending || plan.items.length === 0}
                onClick={submit}
              >
                {pending && (
                  <LoaderCircle
                    aria-hidden="true"
                    className="size-4 animate-spin"
                  />
                )}
                초안 채우기({n(plan.items.length)}개 항목)
              </button>
            </div>
          </div>
        )}
      </div>
    </details>
  );
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div>
      <dt className="text-caption text-muted-foreground">{label}</dt>
      <dd className="font-medium">{n(value)}</dd>
    </div>
  );
}

function ListBlock({ title, rows }: { title: string; rows: string[] }) {
  const shown = rows.slice(0, 15);
  return (
    <div>
      <p className={labelStyles}>{title}</p>
      <ul className="mt-1 list-disc break-all pl-5 text-muted-foreground">
        {shown.map((row) => (
          <li key={row}>{row}</li>
        ))}
        {rows.length > shown.length && (
          <li>외 {n(rows.length - shown.length)}종</li>
        )}
      </ul>
    </div>
  );
}
