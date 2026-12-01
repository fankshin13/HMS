import { describe, expect, it } from "vitest";
import {
  daysUntil,
  dueLabel,
  isOverdue,
  parseRemediationFilters,
  remediationHref,
  seoulToday,
} from "./model";

describe("기한 표시", () => {
  it("남은 날·초과", () => {
    expect(daysUntil("2026-12-08", "2026-12-01")).toBe(7);
    expect(dueLabel("2026-12-08", "2026-12-01", "open")).toBe(
      "2026-12-08 (D-7)",
    );
    expect(dueLabel("2026-12-01", "2026-12-01", "in_progress")).toBe(
      "2026-12-01 (오늘까지)",
    );
    expect(dueLabel("2026-11-28", "2026-12-01", "fixed_pending")).toBe(
      "2026-11-28 (기한 3일 초과)",
    );
  });

  it("완료·위험 수용은 기한 초과로 보지 않는다", () => {
    expect(isOverdue("2026-11-01", "2026-12-01", "verified")).toBe(false);
    expect(isOverdue("2026-11-01", "2026-12-01", "risk_accepted")).toBe(false);
    expect(dueLabel("2026-11-01", "2026-12-01", "verified")).toBe("2026-11-01");
    expect(isOverdue("2026-11-30", "2026-12-01", "open")).toBe(true);
  });

  it("한국 시간 기준 오늘", () => {
    expect(seoulToday(new Date("2026-11-30T15:30:00Z"))).toBe("2026-12-01");
  });
});

describe("필터", () => {
  it("기본은 진행 중 전체, 잘못된 값은 무시", () => {
    expect(parseRemediationFilters({})).toMatchObject({
      status: "active",
      page: 1,
    });
    expect(
      parseRemediationFilters({ status: "x", assignee: "bob", risk: "y" }),
    ).toMatchObject({
      status: "active",
      assignee: undefined,
      risk: undefined,
    });
  });

  it("필터를 유지한 주소", () => {
    const filters = parseRemediationFilters({
      status: "overdue",
      assignee: "me",
      q: "web",
    });
    expect(remediationHref(filters, 2)).toBe(
      "/remediation?status=overdue&assignee=me&q=web&page=2",
    );
    expect(remediationHref(parseRemediationFilters({}), 1)).toBe(
      "/remediation",
    );
  });
});
