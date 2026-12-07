import { describe, expect, it } from "vitest";
import { decodeLastLogin, encodeLastLogin } from "./last-login";

describe("last login cookie", () => {
  it("값을 그대로 되돌린다", () => {
    const value = {
      at: "2026-12-07T01:02:03.456+00:00",
      ip: "10.0.0.1",
      failedSince: 2,
    };
    expect(decodeLastLogin(encodeLastLogin(value))).toEqual(value);
    const first = { at: null, ip: null, failedSince: 0 };
    expect(decodeLastLogin(encodeLastLogin(first))).toEqual(first);
  });

  it("형식이 틀리면 null", () => {
    expect(decodeLastLogin(undefined)).toBeNull();
    expect(decodeLastLogin("not-base64-json")).toBeNull();
    expect(
      decodeLastLogin(
        Buffer.from(
          JSON.stringify({ at: "x", ip: null, failedSince: -1 }),
        ).toString("base64url"),
      ),
    ).toBeNull();
  });
});
