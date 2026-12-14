import { ArrowLeft, Globe } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { z } from "zod";
import { WebCompleteButton } from "@/components/assessments/web-complete-button";
import {
  type WebItem,
  WebItemEditor,
} from "@/components/assessments/web-item-editor";
import { WebTargetPanel } from "@/components/assessments/web-target-panel";
import {
  type ScanJobRow,
  WebScanPanel,
} from "@/components/assessments/web-scan-panel";
import { WebToolImport } from "@/components/assessments/web-tool-import";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { PageHeader } from "@/components/common/page-header";
import { isWebDraft, runStatusLabel } from "@/lib/assessments/labels";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "웹 취약점 점검 입력" };

const assetParam = z.string().uuid().optional().catch(undefined);

export default async function WebAssessmentInputPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { id } = await params;
  if (!z.string().uuid().safeParse(id).success) notFound();
  const rawAsset = (await searchParams).asset;
  const requested = assetParam.parse(
    Array.isArray(rawAsset) ? rawAsset[0] : rawAsset,
  );

  const membership = await getMembershipWithRole([
    "owner",
    "operator",
    "viewer",
  ]);
  if (!membership) notFound();
  const canEdit = membership.role !== "viewer";

  const supabase = await createClient();
  const { data: run, error: runError } = await supabase
    .from("assessment_runs")
    .select("id, tenant_id, title, status, kind, created_at")
    .eq("id", id)
    .is("deleted_at", null)
    .maybeSingle();
  if (runError) {
    console.error("웹 진단 차수 조회 실패", runError.code);
    throw new Error("진단 차수를 불러오지 못했습니다");
  }
  if (!run) notFound();
  if (run.kind !== "web") redirect(`/assessments/${id}`);
  const draft = isWebDraft(run.status, run.kind);

  // 대상 URL: 항목 1개(WA-01) 기준으로 한 줄씩(최대 200개)
  const [targetsResult, vulnResult, uncheckedResult, webAssetsResult] =
    await Promise.all([
      supabase
        .from("inspection_item_results")
        .select("asset_id, assets(hostname, ip_address, purpose, environment)")
        .eq("assessment_run_id", id)
        .eq("item_code", "WA-01")
        .limit(500),
      supabase
        .from("inspection_item_results")
        .select("asset_id")
        .eq("assessment_run_id", id)
        .eq("final_status", "vulnerable")
        .limit(5000),
      // 미점검(판정하지 않은) 항목: 모두 판정해야 점검을 완료할 수 있다
      supabase
        .from("inspection_item_results")
        .select("asset_id")
        .eq("assessment_run_id", id)
        .is("judged_at", null)
        .limit(5000),
      draft && canEdit
        ? supabase
            .from("assets")
            .select("id, hostname, purpose")
            .eq("tenant_id", run.tenant_id)
            .eq("os_type", "webapp")
            .order("hostname")
            .limit(2000)
        : Promise.resolve({ data: [], error: null }),
    ]);
  const lookupError =
    targetsResult.error ??
    vulnResult.error ??
    uncheckedResult.error ??
    webAssetsResult.error;
  if (lookupError) {
    console.error("웹 진단 대상 조회 실패", lookupError.code);
    throw new Error("점검 대상을 불러오지 못했습니다");
  }
  const vulnCount = new Map<string, number>();
  for (const r of vulnResult.data ?? [])
    vulnCount.set(r.asset_id, (vulnCount.get(r.asset_id) ?? 0) + 1);
  const uncheckedCount = new Map<string, number>();
  for (const r of uncheckedResult.data ?? [])
    uncheckedCount.set(r.asset_id, (uncheckedCount.get(r.asset_id) ?? 0) + 1);
  const targets = (targetsResult.data ?? [])
    .map((t) => ({
      assetId: t.asset_id,
      url: t.assets?.hostname ?? "",
      ip: t.assets?.ip_address ?? null,
      serviceName: t.assets?.purpose ?? null,
      production: t.assets?.environment !== "test",
      vulnerable: vulnCount.get(t.asset_id) ?? 0,
      unchecked: uncheckedCount.get(t.asset_id) ?? 0,
    }))
    .sort((a, b) => a.url.localeCompare(b.url));
  const inRun = new Set(targets.map((t) => t.assetId));
  const addable = (webAssetsResult.data ?? [])
    .filter((a) => !inRun.has(a.id))
    .map((a) => ({ id: a.id, url: a.hostname, serviceName: a.purpose }));

  const current =
    targets.find((t) => t.assetId === requested) ?? targets[0] ?? null;

  let items: WebItem[] = [];
  if (current) {
    const { data: results, error } = await supabase
      .from("inspection_item_results")
      .select(
        "id, item_code, final_status, judged_at, compliance_guidelines!inner(name, ref_code, standard_criteria, vulnerable_condition, remediation_guide)",
      )
      .eq("assessment_run_id", id)
      .eq("asset_id", current.assetId)
      .order("item_code");
    if (error) {
      console.error("웹 점검 항목 조회 실패", error.code);
      throw new Error("점검 항목을 불러오지 못했습니다");
    }
    const ids = results.map((r) => r.id);
    const [findingsResult, stepsResult] = await Promise.all([
      supabase
        .from("web_findings")
        .select(
          "result_id, page_menu, uris, parameters, summary, remediation, note, recheck_status, rechecked_at, tool_names",
        )
        .in("result_id", ids),
      supabase
        .from("web_finding_steps")
        .select("result_id, ord, description, image_path")
        .in("result_id", ids)
        .order("ord"),
    ]);
    if (findingsResult.error || stepsResult.error) {
      console.error(
        "웹 발견 내용 조회 실패",
        findingsResult.error?.code ?? stepsResult.error?.code,
      );
      throw new Error("발견 내용을 불러오지 못했습니다");
    }
    const findings = new Map(findingsResult.data.map((f) => [f.result_id, f]));
    items = results.map((r) => {
      const f = findings.get(r.id);
      const g = r.compliance_guidelines;
      return {
        resultId: r.id,
        itemCode: r.item_code,
        refCode: g.ref_code,
        name: g.name,
        criteria: g.standard_criteria,
        vulnerableCondition: g.vulnerable_condition,
        remediationGuide: g.remediation_guide,
        // 판정하지 않은 항목은 '양호'가 아니라 미점검(null)으로 보여 준다.
        // 도구 결과로 채운 초안은 '취약'으로 보이되 확인 전까지 판정하지 않은 것이다.
        status:
          r.judged_at === null
            ? f && r.final_status === "vulnerable"
              ? "vulnerable"
              : null
            : r.final_status,
        toolDraft: r.judged_at === null && f !== undefined,
        toolNames: f?.tool_names ?? [],
        finding: f
          ? {
              pageMenu: f.page_menu,
              uris: f.uris,
              parameters: f.parameters,
              summary: f.summary,
              remediation: f.remediation,
              note: f.note,
              recheckStatus:
                f.recheck_status === "good" || f.recheck_status === "vulnerable"
                  ? f.recheck_status
                  : null,
              recheckedLabel: f.rechecked_at
                ? formatSeoulDateTime(f.rechecked_at)
                : null,
            }
          : null,
        steps: stepsResult.data
          .filter((s) => s.result_id === r.id)
          .map((s) => ({
            description: s.description,
            image_path: s.image_path,
          })),
      };
    });
  }

  // 자동 스캔 요청 이력(최근 10건). 실행기 목록은 소유자만 보이므로 소유자일 때만 '실행기 없음'을 알린다.
  const [jobsResult, runnersResult] = await Promise.all([
    supabase
      .from("web_scan_jobs")
      .select(
        "id, status, mode, approval_doc_no, approver_name, window_start, window_end, finished_at, error, items_drafted, items_skipped_judged",
      )
      .eq("assessment_run_id", id)
      .order("created_at", { ascending: false })
      .limit(10),
    membership.role === "owner"
      ? supabase
          .from("web_scan_runners")
          .select("id", { count: "exact", head: true })
          .eq("tenant_id", run.tenant_id)
          .is("revoked_at", null)
      : Promise.resolve({ count: null, error: null }),
  ]);
  if (jobsResult.error || runnersResult.error) {
    console.error(
      "스캔 요청 조회 실패",
      jobsResult.error?.code ?? runnersResult.error?.code,
    );
    throw new Error("스캔 요청을 불러오지 못했습니다");
  }
  const scanJobs: ScanJobRow[] = jobsResult.data.map((j) => ({
    id: j.id,
    status: j.status,
    mode: j.mode,
    approvalDocNo: j.approval_doc_no,
    approverName: j.approver_name,
    windowLabel: `${formatSeoulDateTime(j.window_start)} ~ ${formatSeoulDateTime(j.window_end)}`,
    finishedLabel: j.finished_at ? formatSeoulDateTime(j.finished_at) : null,
    error: j.error,
    itemsDrafted: j.items_drafted,
    itemsSkippedJudged: j.items_skipped_judged,
  }));
  const hasRunner =
    runnersResult.count === null ? true : runnersResult.count > 0;

  const totalVulnerable = (vulnResult.data ?? []).length;
  const totalUnchecked = (uncheckedResult.data ?? []).length;
  const base = `/assessments/${id}`;

  return (
    <>
      <PageHeader
        title={run.title}
        description={`${formatSeoulDateTime(run.created_at)} 등록 · 웹 취약점 점검 · ${runStatusLabel(run.status, run.kind)} · URL ${targets.length}개 · 취약 ${totalVulnerable}건${draft ? ` · 미점검 ${totalUnchecked}건` : ""}`}
        actions={
          <>
            <Link href={base} className={buttonStyles.secondary}>
              <ArrowLeft aria-hidden="true" className="size-4" />
              진단 결과
            </Link>
            {draft && canEdit && (
              <WebCompleteButton
                runId={id}
                vulnerable={totalVulnerable}
                unchecked={totalUnchecked}
              />
            )}
          </>
        }
      />
      <p className="mb-4 text-body text-muted-foreground">
        {draft
          ? "URL 마다 21개 항목의 판정을 고르고, 취약 항목은 발견 내용(내용 요약 필수)과 재현 절차·화면 캡처를 입력하세요. 모든 항목은 '미점검'으로 시작하며(Burp Suite·ZAP 결과를 올리면 초안을 채울 수 있음), 모든 URL 의 21개 항목을 빠짐없이 판정해야 '점검 완료'를 누를 수 있습니다. 완료하면 위험도를 계산하고 조치 과제를 만듭니다."
          : "점검을 완료한 차수입니다. 발견 내용과 이행점검(조치 후 재점검) 결과를 고칠 수 있습니다. 판정은 '점검 항목 상세 열람'의 판정 변경(사유 기록)으로 바꿉니다."}
      </p>
      {((draft && canEdit && targets.length > 0) || scanJobs.length > 0) && (
        <WebScanPanel
          runId={id}
          jobs={scanJobs}
          editable={draft && canEdit}
          hasRunner={hasRunner}
          productionTargets={targets.filter((t) => t.production).length}
        />
      )}
      {draft && canEdit && targets.length > 0 && (
        <WebToolImport
          runId={id}
          targets={targets.map((t) => ({ assetId: t.assetId, url: t.url }))}
        />
      )}
      <div className="grid gap-6 lg:grid-cols-[18rem_1fr]">
        <WebTargetPanel
          runId={id}
          targets={targets}
          currentAssetId={current?.assetId ?? null}
          editable={draft && canEdit}
          addable={addable}
        />
        <section aria-labelledby="web-items-title" className="min-w-0">
          {current ? (
            <>
              <h2
                id="web-items-title"
                className="mb-3 break-all text-h3 font-semibold"
              >
                {current.url}
                {current.serviceName && (
                  <span className="ml-2 text-body font-normal text-muted-foreground">
                    {current.serviceName}
                  </span>
                )}
              </h2>
              <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
                {items.map((item) => (
                  <li key={item.resultId}>
                    <WebItemEditor
                      runId={id}
                      item={item}
                      mode={!canEdit ? "view" : draft ? "draft" : "completed"}
                    />
                  </li>
                ))}
              </ul>
            </>
          ) : (
            <EmptyState
              icon={Globe}
              title="점검 대상 URL 이 없습니다"
              description={
                draft && canEdit
                  ? "왼쪽에서 URL 을 추가해 주세요."
                  : "이 차수에는 점검 대상이 없습니다."
              }
            />
          )}
        </section>
      </div>
    </>
  );
}
