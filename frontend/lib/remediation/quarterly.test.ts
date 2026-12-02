import { describe, expect, it } from "vitest";
import {
  quarterFromStart,
  quarterOf,
  quarterlyFileName,
  recentQuarters,
  requestSchema,
} from "./quarterly";

describe("quarters", () => {
  it("computes ranges including leap years", () => {
    expect(quarterOf(2026, 4)).toEqual({
      start: "2026-10-01",
      end: "2026-12-31",
      key: "2026-Q4",
      label: "2026년 4분기",
    });
    expect(quarterOf(2028, 1).end).toBe("2028-03-31");
    expect(quarterOf(2026, 2).end).toBe("2026-06-30");
  });
  it("lists recent quarters across years", () => {
    expect(recentQuarters("2026-12-02", 5).map((q) => q.key)).toEqual([
      "2026-Q4",
      "2026-Q3",
      "2026-Q2",
      "2026-Q1",
      "2025-Q4",
    ]);
  });
  it("parses quarter starts", () => {
    expect(quarterFromStart("2026-07-01")?.key).toBe("2026-Q3");
    expect(quarterFromStart("2026-08-01")).toBeNull();
    expect(requestSchema.safeParse({ periodStart: "2026-11-01" }).success).toBe(
      false,
    );
    expect(quarterlyFileName("2026-Q4", "pdf")).toBe(
      "조치결과보고서_2026-Q4.pdf",
    );
  });
});
