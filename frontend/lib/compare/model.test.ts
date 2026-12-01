import { describe, expect, it } from "vitest";
import {
  type CompareRow,
  compareCsv,
  compareQuery,
  parseCompareFilters,
  summarizeComparison,
} from "./model";

const row = (
  change: string,
  host: string,
  code = "U-01",
  target: string | null = "vulnerable",
): CompareRow => ({
  change,
  asset_id: host,
  hostname: host,
  ip_address: null,
  item_code: code,
  item_name: "항목",
  risk_level: "high",
  base_status: "good",
  target_status: target,
  base_score: 0,
  target_score: target === "vulnerable" ? 18 : 0,
});

describe("진단 비교 요약", () => {
  it("분류별 건수·자산별(악화+신규 많은 순)", () => {
    const { counts, assets } = summarizeComparison([
      row("improved", "web-01"),
      row("regressed", "db-01"),
      row("new_vulnerable", "db-01", "U-02"),
      row("still_vulnerable", "web-01", "U-03"),
    ]);
    expect(counts).toEqual({
      regressed: 1,
      new_vulnerable: 1,
      still_vulnerable: 1,
      improved: 1,
      not_assessed: 0,
    });
    expect(
      assets.map((a) => [a.hostname, a.regressed + a.new_vulnerable]),
    ).toEqual([
      ["db-01", 2],
      ["web-01", 0],
    ]);
  });
});

describe("필터·CSV", () => {
  it("잘못된 값 무시, 주소 유지", () => {
    const f = parseCompareFilters({ base: "x", change: "bad", page: "2" });
    expect(f).toEqual({ base: undefined, change: undefined, page: 2 });
    const ok = parseCompareFilters({
      base: "00000000-0000-4000-8000-000000000001",
      change: "improved",
    });
    expect(compareQuery(ok, 3)).toBe(
      "base=00000000-0000-4000-8000-000000000001&change=improved&page=3",
    );
  });

  it("한글 분류·판정, BOM", () => {
    const csv = compareCsv([row("regressed", "db-01")]);
    expect(csv.startsWith("﻿구분,호스트명")).toBe(true);
    expect(csv).toContain("악화,db-01,,U-01,항목,상,양호,취약,18.00\r\n");
  });
});
