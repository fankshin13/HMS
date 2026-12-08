import { describe, expect, it } from "vitest";
import {
  departmentParam,
  goodRate,
  parsePcFilters,
  pcHref,
  rankDepartments,
} from "./model";

describe("PC 현황 필터", () => {
  it("parses period, department and item with safe fallbacks", () => {
    expect(parsePcFilters({})).toEqual({ days: 90 });
    expect(
      parsePcFilters({ days: "30", dept: "정보보호팀", item: "PC-06" }),
    ).toEqual({
      days: 30,
      dept: "정보보호팀",
      item: "PC-06",
    });
    expect(parsePcFilters({ days: "7", item: "U-01" })).toEqual({ days: 90 });
  });

  it("maps department to the RPC value", () => {
    expect(departmentParam(undefined)).toBeNull();
    expect(departmentParam("-")).toBe("");
    expect(departmentParam("영업팀")).toBe("영업팀");
  });

  it("builds links", () => {
    const f = parsePcFilters({ dept: "영업팀" });
    expect(pcHref(f, { item: "PC-06" })).toBe(
      "/dashboard/pc?dept=%EC%98%81%EC%97%85%ED%8C%80&item=PC-06",
    );
    expect(pcHref(parsePcFilters({}), {})).toBe("/dashboard/pc");
    expect(pcHref(f, { dept: undefined, days: 30 })).toBe(
      "/dashboard/pc?days=30",
    );
  });
});

describe("양호율", () => {
  it("computes rate and ranks lowest first", () => {
    expect(goodRate(0, 0)).toBeNull();
    expect(goodRate(17, 1)).toBe(94.4);
    const base = { pcs: 1, assessed: 1, missing: 0, vulnerable_pcs: 0 };
    const ranked = rankDepartments([
      { ...base, department: "A", good_items: 18, vulnerable_items: 0 },
      { ...base, department: "B", good_items: 0, vulnerable_items: 0 },
      { ...base, department: "C", good_items: 9, vulnerable_items: 9 },
    ]);
    expect(ranked.map((d) => [d.department, d.rate])).toEqual([
      ["C", 50],
      ["A", 100],
      ["B", null],
    ]);
  });
});
