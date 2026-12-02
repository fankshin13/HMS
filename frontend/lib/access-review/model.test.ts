import { describe, expect, it } from "vitest";
import {
  currentQuarterStart,
  decideSchema,
  quarterEnd,
  quarterLabel,
} from "./model";

const ID = "6c55bcb3-11e2-4099-969a-6483d755edf9";

describe("access review model", () => {
  it("quarters", () => {
    expect(currentQuarterStart("2026-12-02")).toBe("2026-10-01");
    expect(currentQuarterStart("2027-01-01")).toBe("2027-01-01");
    expect(quarterLabel("2026-10-01")).toBe("2026년 4분기");
    expect(quarterEnd("2026-10-01")).toBe("2026-12-31");
    expect(quarterEnd("2028-01-01")).toBe("2028-03-31");
  });
  it("validates decisions", () => {
    const base = { itemId: ID, newRole: "", reason: "" };
    expect(decideSchema.safeParse({ ...base, decision: "keep" }).success).toBe(
      true,
    );
    expect(
      decideSchema.safeParse({ ...base, decision: "deactivate" }).success,
    ).toBe(false);
    expect(
      decideSchema.safeParse({
        ...base,
        decision: "change_role",
        reason: "업무 변경",
      }).success,
    ).toBe(false);
    expect(
      decideSchema.safeParse({
        ...base,
        decision: "change_role",
        newRole: "viewer",
        reason: "업무 변경",
      }).success,
    ).toBe(true);
  });
});
