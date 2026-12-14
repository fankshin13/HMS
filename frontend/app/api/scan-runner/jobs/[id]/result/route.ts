import { createHash } from "node:crypto";
import { NextResponse } from "next/server";
import { z } from "zod";
import {
  type ImportItem,
  type ImportStats,
  buildImportPlan,
} from "@/lib/assessments/web-import/build";
import {
  MAX_REPORT_BYTES,
  parseToolReport,
} from "@/lib/assessments/web-import/parse";
import { ToolReportError } from "@/lib/assessments/web-import/xml";
import {
  runnerAuth,
  runnerDb,
  runnerDbError,
  runnerError,
} from "@/lib/scan-runner/server";

export const runtime = "nodejs";

const targetsSchema = z.object({
  status: z.string(),
  mode: z.enum(["passive", "active"]).catch("passive"),
  targets: z.array(z.object({ asset_id: z.string().uuid(), url: z.string() })),
});

/**
 * 실행기가 ZAP 스캔(관찰·능동) 결과(XML, 본문 그대로)를 올린다. 서버가 읽어 항목별로 묶은 뒤 판정 초안으로 반영한다.
 * 원본 XML 은 저장하지 않고 SHA-256 만 남긴다. 대상 URL 은 DB 의 작업 기록에서 다시 읽는다.
 */
export async function POST(
  request: Request,
  { params }: { params: Promise<{ id: string }> },
) {
  const auth = runnerAuth(request);
  if (!auth.ok) return auth.response;
  const id = z
    .string()
    .uuid()
    .safeParse((await params).id);
  if (!id.success) return runnerError(404, "not_found", "작업이 없습니다.");
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > MAX_REPORT_BYTES)
    return runnerError(413, "too_large", "결과 파일은 50MB 이하여야 합니다.");
  const bytes = new Uint8Array(await request.arrayBuffer());
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_REPORT_BYTES)
    return runnerError(
      413,
      "too_large",
      "결과 파일은 1바이트~50MB 여야 합니다.",
    );

  const db = runnerDb();
  const job = await db.rpc("runner_web_scan_targets", {
    p_token_hash: auth.tokenHash,
    p_job_id: id.data,
  });
  if (job.error) {
    console.error("스캔 작업 확인 실패", job.error.code);
    return runnerDbError(job.error.code);
  }
  const parsedJob = targetsSchema.safeParse(job.data);
  if (!parsedJob.success)
    return runnerError(500, "failed", "작업 정보를 읽지 못했습니다.");
  if (parsedJob.data.status !== "running")
    return NextResponse.json({ status: parsedJob.data.status });

  const finish = (args: {
    error: string;
    version?: string;
    stats?: ImportStats;
    items?: ImportItem[];
  }) =>
    db.rpc("runner_finish_web_scan", {
      p_token_hash: auth.tokenHash,
      p_job_id: id.data,
      p_error: args.error,
      p_tool_version: (args.version ?? "").slice(0, 100),
      p_file_name: `zap-${parsedJob.data.mode === "active" ? "active" : "baseline"}-${id.data}.xml`,
      p_file_sha256: createHash("sha256").update(bytes).digest("hex"),
      p_stats: args.stats ?? {},
      p_items: args.items ?? [],
    });

  let errorMessage: string | null = null;
  let result: Awaited<ReturnType<typeof finish>>;
  try {
    const report = parseToolReport(new TextDecoder("utf-8").decode(bytes));
    if (report.tool !== "zap") {
      errorMessage = "OWASP ZAP XML 보고서가 아닙니다.";
      result = await finish({ error: errorMessage });
    } else {
      const plan = buildImportPlan(
        report,
        parsedJob.data.targets.map((t) => ({
          assetId: t.asset_id,
          url: t.url,
        })),
        { includeInfo: false },
      );
      result = await finish({
        error: "",
        version: report.version,
        stats: plan.stats,
        items: plan.items,
      });
    }
  } catch (e) {
    errorMessage =
      e instanceof ToolReportError ? e.message : "결과 파일을 읽지 못했습니다.";
    result = await finish({ error: errorMessage });
  }
  if (result.error) {
    console.error("스캔 결과 반영 실패", result.error.code);
    return runnerDbError(result.error.code);
  }
  return NextResponse.json(result.data);
}
