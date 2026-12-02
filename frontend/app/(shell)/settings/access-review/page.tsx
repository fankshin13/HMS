import { ShieldX } from "lucide-react";
import type { Metadata } from "next";
import { EmptyState } from "@/components/common/empty-state";
import { PageHeader } from "@/components/common/page-header";
import {
  CompleteForm,
  DecideForm,
  StartReviewButton,
} from "@/components/settings/access-review-forms";
import {
  DECISION_LABELS,
  INACTIVE_DAYS,
  ROLE_LABELS,
  STATUS_LABELS,
  currentQuarterStart,
  quarterEnd,
  quarterLabel,
} from "@/lib/access-review/model";
import { getMembershipWithRole } from "@/lib/auth/require-role";
import { formatSeoulDateTime } from "@/lib/format";
import { seoulToday } from "@/lib/remediation/model";
import { createClient } from "@/lib/supabase/server";

export const metadata: Metadata = { title: "권한 검토" };

const DESCRIPTION = `분기마다 계정별로 역할이 적절한지 검토합니다. 계정마다 유지·역할 변경·비활성화를 판정하고 검토 완료를 누르면 기록이 확정됩니다(수정 불가). 마지막 로그인이 ${INACTIVE_DAYS}일을 넘은 계정은 '장기 미사용'으로 표시됩니다. 분기 마지막 달에 미완료면 1일과 매주 월요일에 소유자에게 메일로 알립니다.`;

export default async function AccessReviewPage() {
  const owner = await getMembershipWithRole(["owner"]);
  if (!owner)
    return (
      <>
        <PageHeader title="사용자 권한 검토" description={DESCRIPTION} />
        <EmptyState
          icon={ShieldX}
          title="접근 권한이 없습니다"
          description="권한 검토는 워크스페이스 소유자만 할 수 있습니다."
        />
      </>
    );
  const supabase = await createClient();
  const period = currentQuarterStart(seoulToday());
  const [reviewsRes, usersRes] = await Promise.all([
    supabase
      .from("access_reviews")
      .select(
        "id, period_start, status, started_at, completed_at, completed_by, completion_note",
      )
      .eq("tenant_id", owner.tenantId)
      .order("period_start", { ascending: false }),
    supabase
      .from("users")
      .select("id, name, email")
      .eq("tenant_id", owner.tenantId),
  ]);
  if (reviewsRes.error || usersRes.error) {
    console.error(
      "권한 검토 조회 실패",
      reviewsRes.error?.code ?? usersRes.error?.code,
    );
    throw new Error("권한 검토를 불러오지 못했습니다");
  }
  const userName = new Map(usersRes.data.map((u) => [u.id, u.name]));
  const me = usersRes.data.find((u) => u.email === owner.email);
  const current = reviewsRes.data.find((r) => r.period_start === period);
  const past = reviewsRes.data.filter((r) => r.period_start !== period);
  const { data: items, error } = current
    ? await supabase
        .from("access_review_items")
        .select(
          "id, user_id, name, email, role, user_status, last_login_at, registered_at, inactive, decision, new_role, reason, decided_by, decided_at",
        )
        .eq("review_id", current.id)
        .order("inactive", { ascending: false })
        .order("name")
    : { data: [], error: null };
  if (error) {
    console.error("권한 검토 항목 조회 실패", error.code);
    throw new Error("권한 검토를 불러오지 못했습니다");
  }
  const remaining = items.filter((i) => !i.decision).length;

  return (
    <>
      <PageHeader title="사용자 권한 검토" description={DESCRIPTION} />
      <section aria-labelledby="current-review" className="flex flex-col gap-3">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 id="current-review" className="text-h3">
              {quarterLabel(period)} 검토
            </h2>
            <p className="text-caption text-muted-foreground">
              기한 {quarterEnd(period)}
              {current &&
                (current.status === "completed"
                  ? ` · 완료 ${current.completed_at ? formatSeoulDateTime(current.completed_at) : ""} (${userName.get(current.completed_by ?? "") ?? ""})`
                  : ` · 판정 ${items.length - remaining}/${items.length}`)}
            </p>
          </div>
          {(!current || current.status === "open") && (
            <StartReviewButton label={current ? "새 계정 반영" : "검토 시작"} />
          )}
        </div>
        {!current ? (
          <p className="rounded-md border border-border px-3 py-6 text-center text-body text-muted-foreground">
            아직 이번 분기 검토가 시작되지 않았습니다. 매일 오전 9시 15분에
            자동으로 만들어지며, 지금 바로 시작할 수도 있습니다.
          </p>
        ) : (
          <>
            <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
              {items.map((i) => (
                <li key={i.id} className="flex flex-col gap-2 px-3 py-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="font-medium">
                        {i.name}
                        <span className="ml-2 text-body font-normal text-muted-foreground">
                          {i.email}
                        </span>
                      </p>
                      <p className="text-caption text-muted-foreground">
                        {ROLE_LABELS[i.role] ?? i.role} ·{" "}
                        {STATUS_LABELS[i.user_status] ?? i.user_status} · 마지막
                        로그인{" "}
                        {i.last_login_at
                          ? formatSeoulDateTime(i.last_login_at)
                          : "기록 없음"}{" "}
                        · 등록 {formatSeoulDateTime(i.registered_at)}
                      </p>
                      {i.inactive && (
                        <p className="text-caption font-medium text-status-warning">
                          장기 미사용({INACTIVE_DAYS}일 이상 로그인 없음) —
                          비활성화를 검토하세요
                        </p>
                      )}
                    </div>
                    {i.decision && (
                      <div className="text-right text-body">
                        <p
                          className={`font-medium ${i.decision === "keep" ? "" : "text-status-warning"}`}
                        >
                          {DECISION_LABELS[i.decision] ?? i.decision}
                          {i.decision === "change_role" && i.new_role
                            ? ` → ${ROLE_LABELS[i.new_role] ?? i.new_role}`
                            : ""}
                        </p>
                        <p className="text-caption text-muted-foreground">
                          {userName.get(i.decided_by ?? "") ?? ""}
                          {i.decided_at
                            ? ` · ${formatSeoulDateTime(i.decided_at)}`
                            : ""}
                          {i.reason ? ` · ${i.reason}` : ""}
                        </p>
                      </div>
                    )}
                  </div>
                  {!i.decision && current.status === "open" && (
                    <DecideForm
                      itemId={i.id}
                      name={i.name}
                      currentRole={i.role}
                      self={i.user_id === me?.id}
                    />
                  )}
                </li>
              ))}
            </ul>
            {current.status === "open" ? (
              <CompleteForm reviewId={current.id} remaining={remaining} />
            ) : (
              current.completion_note && (
                <p className="text-body text-muted-foreground">
                  검토 의견: {current.completion_note}
                </p>
              )
            )}
          </>
        )}
      </section>
      {past.length > 0 && (
        <section
          aria-labelledby="past-reviews"
          className="mt-8 flex flex-col gap-2"
        >
          <h2 id="past-reviews" className="text-h3">
            지난 검토
          </h2>
          <ul className="flex flex-col divide-y divide-border rounded-md border border-border">
            {past.map((r) => (
              <li
                key={r.id}
                className="flex flex-wrap justify-between gap-2 px-3 py-2 text-body"
              >
                <span className="font-medium">
                  {quarterLabel(r.period_start)}
                </span>
                <span
                  className={
                    r.status === "completed"
                      ? "text-muted-foreground"
                      : "text-status-danger"
                  }
                >
                  {r.status === "completed"
                    ? `완료 ${r.completed_at ? formatSeoulDateTime(r.completed_at) : ""} (${userName.get(r.completed_by ?? "") ?? ""})`
                    : "미완료"}
                </span>
              </li>
            ))}
          </ul>
          <p className="text-caption text-muted-foreground">
            지난 분기 검토 내용은 해당 분기 조치 결과 보고서 9절에서 볼 수
            있습니다.
          </p>
        </section>
      )}
    </>
  );
}
