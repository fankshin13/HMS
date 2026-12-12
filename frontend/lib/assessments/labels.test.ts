import { describe, expect, it } from "vitest";
import {
  isInProgress,
  isWebDraft,
  progressPercentage,
  runStatusLabel,
} from "./labels";

describe("progressPercentage", () => {
  it("is 0 while queued and 100 once parsing is finished", () => {
    expect(progressPercentage("queued", 50, 0)).toBe(0);
    expect(progressPercentage("completed", 50, 50)).toBe(100);
    expect(progressPercentage("scoring", 50, 50)).toBe(99);
    expect(progressPercentage("failed", 50, 10)).toBe(100);
  });

  it("tracks processed assets while parsing but never reports 100 early", () => {
    expect(progressPercentage("parsing", 50, 32)).toBe(64);
    expect(progressPercentage("parsing", 50, 50)).toBe(99);
    expect(progressPercentage("parsing", 0, 0)).toBe(0);
  });
});

describe("isInProgress", () => {
  it("polls while queued, parsing or scoring", () => {
    const statuses: Parameters<typeof isInProgress>[0][] = [
      "queued",
      "parsing",
      "scoring",
      "completed",
      "failed",
    ];
    expect(statuses.map(isInProgress)).toEqual([
      true,
      true,
      true,
      false,
      false,
    ]);
  });
});

describe("runStatusLabel", () => {
  it("shows web drafts as 입력 중", () => {
    expect(runStatusLabel("parsing", "web")).toBe("입력 중");
    expect(runStatusLabel("parsing", "script")).toBe("파싱·판정 중");
    expect(runStatusLabel("completed", "web")).toBe("분석 완료");
    expect(isWebDraft("parsing", "web")).toBe(true);
    expect(isWebDraft("completed", "web")).toBe(false);
  });
});
