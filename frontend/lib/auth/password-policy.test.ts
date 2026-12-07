import { describe, expect, it } from "vitest";
import {
  passwordChangeReason,
  passwordClasses,
  passwordDaysLeft,
  passwordExpired,
  passwordProblem,
} from "./password-policy";

describe("passwordProblem", () => {
  it("3종류 8자 이상 또는 2종류 10자 이상을 통과시킨다", () => {
    expect(passwordProblem("Abcdef1!")).toBeNull();
    expect(passwordProblem("abcdefgh12")).toBeNull();
  });

  it("조합·길이가 모자라면 거부한다", () => {
    expect(passwordProblem("abcdef12")).not.toBeNull(); // 2종류 8자
    expect(passwordProblem("Abc1!")).not.toBeNull(); // 3종류 5자
    expect(passwordProblem("abcdefghijkl")).not.toBeNull(); // 1종류
  });

  it("아이디 포함·같은 문자 4연속·공백·72바이트 초과를 거부한다", () => {
    expect(passwordProblem("Xadmin12!", "admin")).toContain("아이디");
    expect(passwordProblem("Aaaaa12!")).toContain("연속");
    expect(passwordProblem("Abc 12345!")).toContain("공백");
    expect(passwordProblem(`Aa1!${"가".repeat(30)}`)).toContain("바이트");
  });

  it("문자 종류를 센다", () => {
    expect(passwordClasses("aA1!")).toBe(4);
    expect(passwordClasses("한글abc")).toBe(2);
  });
});

describe("passwordExpired", () => {
  const now = new Date("2026-12-07T00:00:00Z");

  it("90일이 지났거나 기록이 없으면 만료", () => {
    expect(passwordExpired(null, now)).toBe(true);
    expect(passwordExpired("2026-09-08T00:00:00Z", now)).toBe(true);
    expect(passwordExpired("2026-09-09T00:00:01Z", now)).toBe(false);
  });

  it("바꿀 이유를 우선순위대로 알려준다", () => {
    expect(
      passwordChangeReason({
        mustChangePassword: true,
        passwordChangedAt: now.toISOString(),
      }),
    ).toBe("must_change");
    expect(
      passwordChangeReason({
        mustChangePassword: false,
        passwordChangedAt: null,
      }),
    ).toBe("expired");
    expect(
      passwordChangeReason({
        mustChangePassword: false,
        passwordChangedAt: new Date().toISOString(),
      }),
    ).toBeNull();
  });
});

describe("passwordDaysLeft", () => {
  it("90일 주기의 남은 일수", () => {
    const now = new Date("2026-12-07T00:00:00Z");
    expect(passwordDaysLeft("2026-12-07T00:00:00Z", now)).toBe(90);
    expect(passwordDaysLeft("2026-09-01T00:00:00Z", now)).toBeLessThanOrEqual(
      0,
    );
    expect(passwordDaysLeft(null, now)).toBeNull();
  });
});
