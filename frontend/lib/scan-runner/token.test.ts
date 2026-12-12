import { describe, expect, it } from "vitest";
import { bearerToken, generateRunnerToken, hashRunnerToken } from "./token";

describe("runner token", () => {
  it("generates unique tokens in the expected format", () => {
    const a = generateRunnerToken();
    const b = generateRunnerToken();
    expect(a).toMatch(/^hmsr_[A-Za-z0-9_-]{43}$/);
    expect(a).not.toBe(b);
    expect(hashRunnerToken(a)).toMatch(/^[0-9a-f]{64}$/);
    expect(hashRunnerToken(a)).toBe(hashRunnerToken(a));
  });

  it("reads only well-formed bearer tokens", () => {
    const token = generateRunnerToken();
    expect(bearerToken(`Bearer ${token}`)).toBe(token);
    expect(bearerToken(token)).toBeNull();
    expect(bearerToken("Bearer hmsr_short")).toBeNull();
    expect(bearerToken(null)).toBeNull();
  });
});
