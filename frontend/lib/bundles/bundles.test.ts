import { describe, expect, it } from "vitest";
import {
  bundleErrorMessage,
  daysBetween,
  defaultPeriod,
  periodSchema,
  saveBundleSchema,
  seoulRange,
} from "./bundles";

describe("진단 묶음 기간", () => {
  it("서울 날짜 기간을 끝 날 다음 자정까지로 바꾼다", () => {
    expect(seoulRange("2026-12-01", "2026-12-31")).toEqual([
      "2026-12-01T00:00:00+09:00",
      "2027-01-01T00:00:00+09:00",
    ]);
  });

  it("최대 366일, 끝이 시작보다 앞서면 거절한다", () => {
    expect(daysBetween("2026-01-01", "2026-12-31")).toBe(364);
    expect(
      periodSchema.safeParse({ start: "2026-01-01", end: "2027-01-02" })
        .success,
    ).toBe(true);
    expect(
      periodSchema.safeParse({ start: "2026-01-01", end: "2027-01-03" })
        .success,
    ).toBe(false);
    expect(
      periodSchema.safeParse({ start: "2026-12-02", end: "2026-12-01" })
        .success,
    ).toBe(false);
    expect(
      periodSchema.safeParse({ start: "2026-13-01", end: "2026-12-01" })
        .success,
    ).toBe(false);
  });

  it("기본 기간은 서울 오늘과 30일 전", () => {
    // 2026-12-10 23:30 UTC = 서울 12-11 08:30
    expect(defaultPeriod(new Date("2026-12-10T23:30:00Z"))).toEqual({
      start: "2026-11-11",
      end: "2026-12-11",
    });
  });
});

describe("진단 묶음 저장 입력", () => {
  const ok = {
    bundleId: null,
    title: " 12월 정기 진단 ",
    periodStart: "2026-12-01",
    periodEnd: "2026-12-31",
    runIds: ["7d4b1f0e-2c55-4c2f-9d1a-0b5f6a7c8d90"],
  };
  it("이름 앞뒤 공백을 지운다", () => {
    expect(saveBundleSchema.parse(ok).title).toBe("12월 정기 진단");
  });
  it("차수가 없거나 이름이 비면 거절한다", () => {
    expect(saveBundleSchema.safeParse({ ...ok, runIds: [] }).success).toBe(
      false,
    );
    expect(saveBundleSchema.safeParse({ ...ok, title: "  " }).success).toBe(
      false,
    );
  });
});

describe("오류 문구", () => {
  it("DB 검증 메시지는 그대로, 나머지는 정해진 문구", () => {
    expect(
      bundleErrorMessage("22023", "기간이 올바르지 않습니다(최대 1년)"),
    ).toBe("기간이 올바르지 않습니다(최대 1년).");
    expect(bundleErrorMessage("55000")).toContain("보고서를 만드는 중");
    expect(bundleErrorMessage("XX000")).toContain("저장하지 못했습니다");
  });
});
