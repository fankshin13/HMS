import { describe, expect, it } from "vitest";
import { type TaskLite, summarizeRemediation } from "./summary";

const today = "2026-12-01";
const t = (
  status: TaskLite["status"],
  due: string,
  who: string | null,
  risk = "critical",
): TaskLite => ({
  status,
  due_date: due,
  assignee_user_id: who,
  risk_category: risk,
});
const names = new Map([
  ["u1", "홍길동"],
  ["u2", "김민지"],
]);

describe("조치 이행 현황", () => {
  it("통합된 과제는 집계에서 뺀다", () => {
    const s = summarizeRemediation(
      [t("open", "2026-11-30", "u1"), t("merged", "2026-11-30", "u1")],
      names,
      today,
    );
    expect(s.total).toBe(1);
    expect(s.overdue).toBe(1);
  });

  it("진행·기한 초과·이번 주·완료율", () => {
    const s = summarizeRemediation(
      [
        t("open", "2026-11-30", "u1"), // 초과
        t("in_progress", "2026-12-05", "u1", "warning"), // 이번 주
        t("fixed_pending", "2026-12-20", "u2", "caution"),
        t("verified", "2026-11-01", "u2"), // 완료는 초과 아님
        t("risk_accepted", "2026-11-01", null),
        t("open", "2026-12-30", null),
      ],
      names,
      today,
    );
    expect(s).toMatchObject({
      total: 6,
      active: 4,
      overdue: 1,
      dueThisWeek: 1,
      fixedPending: 1,
      verified: 1,
      riskAccepted: 1,
      completionRate: 20, // 1 / (6 - 1)
      activeByRisk: { critical: 2, warning: 1, caution: 1 },
    });
  });

  it("담당자별: 기한 초과 많은 순, 미지정 포함, 위험 수용만 있는 담당자 제외", () => {
    const s = summarizeRemediation(
      [
        t("open", "2026-12-30", "u2"),
        t("open", "2026-11-20", "u1"),
        t("in_progress", "2026-11-25", "u1"),
        t("open", "2026-12-30", null),
        t("risk_accepted", "2026-12-30", "u3"),
      ],
      names,
      today,
    );
    expect(s.byAssignee.map((r) => [r.name, r.active, r.overdue])).toEqual([
      ["홍길동", 2, 2],
      ["김민지", 1, 0],
      ["미지정", 1, 0],
    ]);
  });

  it("과제가 없으면 완료율 없음", () => {
    expect(summarizeRemediation([], names, today).completionRate).toBeNull();
  });
});
