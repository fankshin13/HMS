import { describe, expect, it } from "vitest";
import {
  compareItemCodes,
  groupByDomain,
  indexMappings,
  saveMappingSchema,
  summarizeStatuses,
} from "./model";

describe("ISMS-P model", () => {
  it("summarises statuses and keeps domain order", () => {
    const rows = [
      { domain: "2.5", status: "compliant" as const },
      { domain: "2.5", status: "partial" as const },
      { domain: "2.6", status: "noncompliant" as const },
      { domain: "2.10", status: "compliant" as const },
    ];
    expect(summarizeStatuses(rows)).toEqual({
      compliant: 2,
      partial: 1,
      noncompliant: 1,
      not_applicable: 0,
    });
    expect(groupByDomain(rows).map((g) => [g.domain, g.rows.length])).toEqual([
      ["2.5", 2],
      ["2.6", 1],
      ["2.10", 1],
    ]);
  });

  it("indexes mappings both ways", () => {
    const { byItem, byControl } = indexMappings([
      { item_code: "U-01", control_code: "2.5.5", is_default: true },
      { item_code: "U-01", control_code: "2.6.6", is_default: true },
      { item_code: "W-01", control_code: "2.5.5", is_default: false },
    ]);
    expect(byItem.get("U-01")).toEqual(["2.5.5", "2.6.6"]);
    expect(byControl.get("2.5.5")).toEqual(["U-01", "W-01"]);
  });

  it("orders item codes by group then number", () => {
    expect(
      ["CA-02", "S-01", "W-01", "U-10", "N-02", "U-02", "WEB-03", "D-01"].sort(
        compareItemCodes,
      ),
    ).toEqual([
      "U-02",
      "U-10",
      "W-01",
      "D-01",
      "WEB-03",
      "N-02",
      "S-01",
      "CA-02",
    ]);
  });

  it("validates save requests", () => {
    expect(
      saveMappingSchema.safeParse({
        mode: "save",
        itemCode: "WEB-04",
        controls: ["2.10.3"],
      }).success,
    ).toBe(true);
    expect(
      saveMappingSchema.safeParse({
        mode: "save",
        itemCode: "U-01",
        controls: ["2.5.1", "2.5.2", "2.5.3", "2.5.4", "2.5.5", "2.6.1"],
      }).success,
    ).toBe(false);
    expect(
      saveMappingSchema.safeParse({
        mode: "save",
        itemCode: "U-01;drop",
        controls: [],
      }).success,
    ).toBe(false);
    expect(
      saveMappingSchema.safeParse({ mode: "reset", itemCode: "N-38" }).success,
    ).toBe(true);
  });
});
