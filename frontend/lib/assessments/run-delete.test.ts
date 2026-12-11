import { describe, expect, it } from "vitest";
import {
  BLOCKER_MESSAGES,
  deleteCheckSchema,
  deleteErrorMessage,
  deleteRunInputSchema,
} from "./run-delete";

const runId = "6f1c2a8e-4b1d-4c55-9a0e-1f2b3c4d5e6f";

describe("deleteRunInputSchema", () => {
  it("requires a reason", () => {
    expect(
      deleteRunInputSchema.safeParse({ runId, reason: "  " }).success,
    ).toBe(false);
    expect(
      deleteRunInputSchema.safeParse({ runId, reason: "x".repeat(501) })
        .success,
    ).toBe(false);
    expect(
      deleteRunInputSchema.parse({ runId, reason: " 중복 업로드 " }).reason,
    ).toBe("중복 업로드");
  });
});

describe("deleteErrorMessage", () => {
  it("prefers the blocker detail", () => {
    expect(deleteErrorMessage("55000", "remediation_in_use")).toBe(
      BLOCKER_MESSAGES.remediation_in_use,
    );
  });
  it("maps common codes", () => {
    expect(deleteErrorMessage("42501")).toContain("권한");
    expect(deleteErrorMessage("22023")).toContain("사유");
    expect(deleteErrorMessage(undefined)).toContain("삭제하지 못했습니다");
  });
});

describe("deleteCheckSchema", () => {
  it("reads the DB check result", () => {
    const parsed = deleteCheckSchema.parse({
      blocker: null,
      result_count: 18,
      asset_count: 1,
      task_count: 7,
      bundle_count: 0,
    });
    expect(parsed.blocker).toBeNull();
    expect(deleteCheckSchema.safeParse({ blocker: "other" }).success).toBe(
      false,
    );
  });
});
