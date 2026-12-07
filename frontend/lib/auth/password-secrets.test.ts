import { describe, expect, it } from "vitest";
import { passwordProblem } from "./password-policy";
import {
  RESET_TICKET_TTL_MS,
  issueResetTicket,
  passwordHmac,
  resetTicketValid,
  temporaryPassword,
} from "./password-secrets";

const USER = "8f0c2a4e-1111-4222-8333-944455556666";

describe("passwordHmac", () => {
  it("키·사용자·비밀번호가 같을 때만 같은 값", () => {
    const base = passwordHmac(USER, "Secret12!", "k");
    expect(base).toMatch(/^[0-9a-f]{64}$/);
    expect(passwordHmac(USER, "Secret12!", "k")).toBe(base);
    expect(passwordHmac(USER, "Secret12!", "other")).not.toBe(base);
    expect(passwordHmac("someone-else", "Secret12!", "k")).not.toBe(base);
  });
});

describe("temporaryPassword", () => {
  it("정책을 통과하는 16자 임시 비밀번호", () => {
    for (let i = 0; i < 50; i += 1) {
      const password = temporaryPassword();
      expect(password).toHaveLength(16);
      expect(passwordProblem(password)).toBeNull();
    }
  });
});

describe("reset ticket", () => {
  it("같은 사용자·기한 안에서만 유효", () => {
    const now = 1_000_000;
    const ticket = issueResetTicket(USER, "k", now);
    expect(resetTicketValid(ticket, USER, "k", now + 1000)).toBe(true);
    expect(resetTicketValid(ticket, "other", "k", now + 1000)).toBe(false);
    expect(resetTicketValid(ticket, USER, "x", now + 1000)).toBe(false);
    expect(
      resetTicketValid(ticket, USER, "k", now + RESET_TICKET_TTL_MS + 1),
    ).toBe(false);
    expect(resetTicketValid(undefined, USER, "k", now)).toBe(false);
    expect(resetTicketValid("garbage", USER, "k", now)).toBe(false);
  });
});
