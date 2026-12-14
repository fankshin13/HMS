import { Server } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { ImportanceForm } from "@/components/assets/importance-form";
import { AssetFilterForm } from "@/components/assets/asset-filter-form";
import { EnvironmentForm } from "@/components/assets/environment-form";
import { IpForm } from "@/components/assets/ip-form";
import { LabelForm } from "@/components/assets/label-form";
import { ScheduleForm } from "@/components/assets/schedule-form";
import { RiskBadge } from "@/components/assessment/risk-badge";
import { buttonStyles } from "@/components/common/button-styles";
import { EmptyState } from "@/components/common/empty-state";
import { Forbidden } from "@/components/common/forbidden";
import { PageHeader } from "@/components/common/page-header";
import {
  assetRisk,
  assetsHref,
  collectTags,
  filterAssets,
  paginate,
  parseAssetFilters,
} from "@/lib/assets/filters";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import { osLabel } from "@/lib/os";
import {
  SCHEDULE_STATUS_TONES,
  SOURCE_LABELS,
  isScheduleStatus,
  scheduleLabel,
} from "@/lib/schedule/model";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "자산 목록" };

export default async function AssetsPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const membership = await getMembershipWithRole([
    "owner",
    "operator",
    "viewer",
  ]);
  if (!membership)
    return (
      <Forbidden description="워크스페이스 구성원만 자산 목록을 볼 수 있습니다." />
    );

  const supabase = await createClient();
  const [assets, policy, schedule, overrides] = await Promise.all([
    supabase.rpc("get_asset_overview", { p_tenant_id: membership.tenantId }),
    supabase
      .from("risk_scoring_policies")
      .select("critical_threshold, warning_threshold")
      .eq("tenant_id", membership.tenantId)
      .maybeSingle(),
    supabase.rpc("get_assessment_schedule", {
      p_tenant_id: membership.tenantId,
    }),
    supabase
      .from("assets")
      .select(
        "id, hostname, schedule_interval_months, schedule_excluded, environment",
      )
      .eq("tenant_id", membership.tenantId),
  ]);
  if (assets.error || policy.error || schedule.error || overrides.error) {
    console.error(
      "자산 목록 조회 실패",
      assets.error?.code ??
        policy.error?.code ??
        schedule.error?.code ??
        overrides.error?.code,
    );
    throw new Error("자산 목록을 불러오지 못했습니다");
  }
  const thresholds = {
    critical: policy.data?.critical_threshold ?? 15,
    warning: policy.data?.warning_threshold ?? 8,
  };
  const canEdit = membership.role !== "viewer";
  const isOwner = membership.role === "owner";
  const scheduleById = new Map(schedule.data.map((s) => [s.asset_id, s]));
  const overrideById = new Map(overrides.data.map((o) => [o.id, o]));
  // PC 는 자산번호로 표시하고, 실제 컴퓨터 이름은 소유자·작업자에게만 보조로 보인다(실명 포함 가능)
  const rows = assets.data.map((a) => {
    const computerName = overrideById.get(a.asset_id)?.hostname;
    return {
      ...a,
      computer_name:
        canEdit && computerName && computerName !== a.hostname
          ? computerName
          : null,
      schedule_status: scheduleById.get(a.asset_id)?.schedule_status,
    };
  });
  const filters = parseAssetFilters(await searchParams);
  const filtered = filterAssets(rows, filters, thresholds);
  const { items: pageItems, page, pages } = paginate(filtered, filters.page);
  const filtering = Boolean(
    filters.q ||
    filters.os ||
    filters.risk ||
    filters.ip ||
    filters.schedule ||
    filters.tag,
  );

  return (
    <>
      <PageHeader
        title="자산 목록"
        description="진단 대상 자산의 라벨·태그·IP 와 자산 중요도(기밀성·무결성·가용성, 각 1~3점)를 관리합니다. 업로드한 결과 파일의 IP 는 가명 처리되므로 IP 는 여기서 직접 입력하고, IP 가 없는 클라우드 계정 등은 라벨·태그로 구분합니다. 중요도를 바꾸면 위험 점수가 다시 계산됩니다."
        actions={
          <div className="flex flex-wrap gap-2">
            {isOwner && (
              <Link href="/assets/register" className={buttonStyles.secondary}>
                자산 대장 등록(엑셀)
              </Link>
            )}
            {isOwner && (
              <Link href="/assets/merge" className={buttonStyles.secondary}>
                자산 합치기
              </Link>
            )}
            <Link href="/scripts" className={buttonStyles.secondary}>
              자산 등록 방법 안내
            </Link>
          </div>
        }
      />
      {assets.data.length === 0 ? (
        <EmptyState
          icon={Server}
          title="등록된 진단 대상 자산이 없습니다"
          description="진단 스크립트를 실행하고 결과 파일을 업로드하면 자산이 자동 등록됩니다."
          action={
            canEdit ? (
              <Link href="/assessments/new" className={buttonStyles.primary}>
                결과 파일 업로드하기
              </Link>
            ) : undefined
          }
        />
      ) : (
        <section aria-labelledby="assets-title" className="flex flex-col gap-3">
          <h2 id="assets-title" className="sr-only">
            자산 목록
          </h2>
          <AssetFilterForm filters={filters} tags={collectTags(rows)} />
          <p role="status" className="text-body text-muted-foreground">
            {filtering
              ? `검색 결과 ${filtered.length.toLocaleString("ko-KR")}대 / 전체 ${assets.data.length.toLocaleString("ko-KR")}대`
              : `전체 ${assets.data.length.toLocaleString("ko-KR")}대`}{" "}
            · 최고 위험 점수 높은 순{pages > 1 ? ` · ${page}/${pages}쪽` : ""}
          </p>
          {filtered.length === 0 && (
            <p className="rounded-md border border-border px-3 py-6 text-center text-body text-muted-foreground">
              조건에 맞는 자산이 없습니다. 검색어나 필터를 바꿔 보세요.
            </p>
          )}
          <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
            {pageItems.map((asset) => {
              const score = Number(asset.max_risk_score);
              const importance =
                asset.confidentiality_score +
                asset.integrity_score +
                asset.availability_score;
              const plan = scheduleById.get(asset.asset_id);
              const override = overrideById.get(asset.asset_id);
              const planStatus =
                plan && isScheduleStatus(plan.schedule_status)
                  ? plan.schedule_status
                  : "upcoming";
              return (
                <li
                  key={asset.asset_id}
                  className="flex flex-col gap-3 px-3 py-3"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="truncate font-medium">
                        {asset.label && (
                          <span className="mr-2">{asset.label}</span>
                        )}
                        <span
                          className={
                            asset.label
                              ? "text-body font-normal text-muted-foreground"
                              : undefined
                          }
                        >
                          {asset.hostname}
                        </span>
                        {asset.computer_name && (
                          <span className="ml-2 text-caption font-normal text-muted-foreground">
                            컴퓨터 이름 {asset.computer_name}
                          </span>
                        )}
                        <span
                          className={`ml-2 text-body font-normal text-muted-foreground ${asset.ip_address ? "font-mono" : ""}`}
                        >
                          {asset.ip_address ?? "IP 미입력"}
                        </span>
                      </p>
                      {asset.tags.length > 0 && (
                        <ul
                          aria-label="태그"
                          className="mt-1 flex flex-wrap gap-1"
                        >
                          {asset.tags.map((tag) => (
                            <li key={tag}>
                              <Link
                                href={assetsHref(
                                  { ...filters, tag, page: 1 },
                                  1,
                                )}
                                className="inline-flex min-h-6 items-center rounded-sm border border-border px-1.5 text-caption text-muted-foreground hover:bg-card"
                              >
                                {tag}
                              </Link>
                            </li>
                          ))}
                        </ul>
                      )}
                      {(asset.department || asset.asset_no) && (
                        <p className="text-caption text-muted-foreground">
                          {[
                            asset.department && `사용부서 ${asset.department}`,
                            asset.asset_no && `자산번호 ${asset.asset_no}`,
                          ]
                            .filter(Boolean)
                            .join(" · ")}
                        </p>
                      )}
                      <p className="text-caption text-muted-foreground">
                        {override?.environment === "test" ? "테스트" : "운영"} ·{" "}
                        {osLabel(asset.os_type, asset.os_version)} · 중요도{" "}
                        {importance}({asset.confidentiality_score}·
                        {asset.integrity_score}·{asset.availability_score})
                        {asset.last_assessed_at
                          ? ` · 최근 진단 ${formatSeoulDateTime(asset.last_assessed_at)}`
                          : " · 진단 기록 없음"}
                      </p>
                      {plan && (
                        <p
                          className={`text-caption font-medium ${SCHEDULE_STATUS_TONES[planStatus]}`}
                        >
                          {scheduleLabel(plan)}
                          <span className="font-normal text-muted-foreground">
                            {planStatus !== "excluded" &&
                              ` · 주기 ${plan.interval_months}개월(${SOURCE_LABELS[plan.interval_source] ?? plan.interval_source})`}
                          </span>
                        </p>
                      )}
                    </div>
                    <div className="flex flex-col items-start gap-1 text-body sm:items-end">
                      <RiskBadge
                        category={assetRisk(asset, thresholds)}
                        score={score}
                      />
                      <span className="text-caption text-muted-foreground">
                        취약 {asset.vulnerable} · 긴급 {asset.critical} / 점검{" "}
                        {asset.checks}
                      </span>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-end justify-between gap-3">
                    {canEdit ? (
                      <div className="flex flex-wrap items-end gap-x-6 gap-y-2">
                        <LabelForm
                          assetId={asset.asset_id}
                          hostname={asset.hostname}
                          label={asset.label}
                          tags={asset.tags}
                        />
                        <IpForm
                          assetId={asset.asset_id}
                          hostname={asset.hostname}
                          ipAddress={asset.ip_address}
                        />
                        <ImportanceForm
                          assetId={asset.asset_id}
                          hostname={asset.hostname}
                          values={{
                            confidentiality: asset.confidentiality_score,
                            integrity: asset.integrity_score,
                            availability: asset.availability_score,
                          }}
                        />
                        {isOwner && (
                          <EnvironmentForm
                            assetId={asset.asset_id}
                            hostname={asset.hostname}
                            environment={override?.environment ?? "production"}
                          />
                        )}
                        {isOwner && (
                          <ScheduleForm
                            assetId={asset.asset_id}
                            hostname={asset.hostname}
                            intervalOverride={
                              override?.schedule_interval_months ?? null
                            }
                            excluded={override?.schedule_excluded ?? false}
                            defaultLabel={
                              plan && plan.interval_source !== "override"
                                ? `${plan.interval_months}개월`
                                : "중요도별"
                            }
                          />
                        )}
                      </div>
                    ) : (
                      <span />
                    )}
                    {asset.latest_run_id && (
                      <Link
                        href={`/assessments/${asset.latest_run_id}/items?asset=${asset.asset_id}`}
                        className={buttonStyles.secondary}
                      >
                        최근 진단 항목 보기
                      </Link>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
          {pages > 1 && (
            <nav
              aria-label="페이지"
              className="flex items-center justify-between gap-2"
            >
              {page > 1 ? (
                <Link
                  href={assetsHref(filters, page - 1)}
                  className={buttonStyles.secondary}
                >
                  이전
                </Link>
              ) : (
                <span />
              )}
              <span className="text-body text-muted-foreground">
                {page} / {pages}
              </span>
              {page < pages ? (
                <Link
                  href={assetsHref(filters, page + 1)}
                  className={buttonStyles.secondary}
                >
                  다음
                </Link>
              ) : (
                <span />
              )}
            </nav>
          )}
        </section>
      )}
    </>
  );
}
