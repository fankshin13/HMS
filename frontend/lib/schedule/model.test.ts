import { describe, expect, it } from "vitest";
import {
  bandsLabel,
  matchesSchedule,
  scheduleLabel,
  schedulePolicySchema,
} from "./model";

describe("schedule model", () => {
  it("labels next due", () => {
    expect(
      scheduleLabel({
        schedule_status: "this_month",
        next_due_on: "2026-12-20",
        days_left: 13,
      }),
    ).toBe("다음 진단 2026-12-20 (D-13)");
    expect(
      scheduleLabel({
        schedule_status: "overdue",
        next_due_on: "2026-12-01",
        days_left: -6,
      }),
    ).toBe("다음 진단 2026-12-01 (6일 초과)");
    expect(
      scheduleLabel({
        schedule_status: "never",
        next_due_on: null,
        days_left: null,
      }),
    ).toBe("진단 이력 없음");
    expect(
      scheduleLabel({
        schedule_status: "excluded",
        next_due_on: "2027-01-01",
        days_left: 5,
      }),
    ).toBe("일정 관리 제외");
  });
  it("filters", () => {
    expect(matchesSchedule("never", "attention")).toBe(true);
    expect(matchesSchedule("this_month", "overdue")).toBe(false);
    expect(matchesSchedule("upcoming", "attention")).toBe(false);
    expect(matchesSchedule("excluded", "excluded")).toBe(true);
  });
  it("validates policy bands", () => {
    expect(
      schedulePolicySchema.safeParse({
        highMinImportance: "7",
        lowMaxImportance: "4",
        highMonths: "3",
        mediumMonths: "6",
        lowMonths: "12",
      }).success,
    ).toBe(true);
    expect(
      schedulePolicySchema.safeParse({
        highMinImportance: 5,
        lowMaxImportance: 5,
        highMonths: 3,
        mediumMonths: 6,
        lowMonths: 12,
      }).success,
    ).toBe(false);
    expect(bandsLabel({ highMinImportance: 7, lowMaxImportance: 4 })).toEqual({
      high: "7~9",
      medium: "5~6",
      low: "3~4",
    });
    expect(
      bandsLabel({ highMinImportance: 5, lowMaxImportance: 4 }).medium,
    ).toBe("없음");
  });
});
