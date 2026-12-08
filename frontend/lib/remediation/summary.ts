import { ACTIVE_STATUSES, type RemediationStatus, daysUntil } from "./model";

export type TaskLite = {
  status: RemediationStatus;
  due_date: string;
  assignee_user_id: string | null;
  risk_category: string;
};

export type AssigneeRow = {
  id: string | null; // null: 미지정
  name: string;
  active: number;
  overdue: number;
  fixedPending: number;
  verified: number;
};

export type RemediationOverview = {
  total: number;
  active: number;
  overdue: number;
  dueThisWeek: number;
  fixedPending: number;
  verified: number;
  riskAccepted: number;
  /** 완료 ÷ (전체 − 위험 수용), 소수 첫째 자리 %. 대상이 없으면 null */
  completionRate: number | null;
  activeByRisk: Record<"critical" | "warning" | "caution", number>;
  byAssignee: AssigneeRow[];
};

/** 조치 과제 현황 집계(한국 시간 기준 today). 대시보드용 순수 함수. */
export function summarizeRemediation(
  all: TaskLite[],
  names: Map<string, string>,
  today: string,
): RemediationOverview {
  // 자산 합치기로 '통합됨'이 된 과제는 남긴 과제와 겹치므로 집계에서 뺀다
  const tasks = all.filter((t) => t.status !== "merged");
  const isActive = (t: TaskLite) => ACTIVE_STATUSES.includes(t.status);
  const isOverdue = (t: TaskLite) =>
    isActive(t) && daysUntil(t.due_date, today) < 0;
  const active = tasks.filter(isActive);
  const verified = tasks.filter((t) => t.status === "verified").length;
  const riskAccepted = tasks.filter((t) => t.status === "risk_accepted").length;
  const denominator = tasks.length - riskAccepted;

  const rows = new Map<string, AssigneeRow>();
  for (const t of tasks) {
    const key = t.assignee_user_id ?? "";
    const row =
      rows.get(key) ??
      ({
        id: t.assignee_user_id,
        name: t.assignee_user_id
          ? (names.get(t.assignee_user_id) ?? "알 수 없음")
          : "미지정",
        active: 0,
        overdue: 0,
        fixedPending: 0,
        verified: 0,
      } satisfies AssigneeRow);
    if (isActive(t)) row.active += 1;
    if (isOverdue(t)) row.overdue += 1;
    if (t.status === "fixed_pending") row.fixedPending += 1;
    if (t.status === "verified") row.verified += 1;
    rows.set(key, row);
  }

  return {
    total: tasks.length,
    active: active.length,
    overdue: tasks.filter(isOverdue).length,
    dueThisWeek: active.filter((t) => {
      const d = daysUntil(t.due_date, today);
      return d >= 0 && d <= 7;
    }).length,
    fixedPending: tasks.filter((t) => t.status === "fixed_pending").length,
    verified,
    riskAccepted,
    completionRate:
      denominator > 0 ? Math.round((verified / denominator) * 1000) / 10 : null,
    activeByRisk: {
      critical: active.filter((t) => t.risk_category === "critical").length,
      warning: active.filter((t) => t.risk_category === "warning").length,
      caution: active.filter((t) => t.risk_category === "caution").length,
    },
    byAssignee: [...rows.values()]
      .filter((r) => r.active > 0 || r.verified > 0)
      .sort(
        (a, b) =>
          b.overdue - a.overdue ||
          b.active - a.active ||
          a.name.localeCompare(b.name, "ko"),
      ),
  };
}
