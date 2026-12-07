import { describe, expect, it } from "vitest";
import { ipAllowed, parseCidrs } from "./ip";
import { hit, resetRateLimits } from "./rate-limit";
import {
  SESSION_CHECK_INTERVAL_MS,
  sessionCheckDue,
  sessionExpired,
  sessionLimits,
} from "./session";

describe("ip allowlist", () => {
  it("parses and ignores bad entries", () => {
    expect(
      parseCidrs(
        "10.0.0.0/8, 203.0.113.7  bad 300.1.1.1 1.2.3.4/40 2001:db8::1",
      ),
    ).toEqual(["10.0.0.0/8", "203.0.113.7", "2001:db8::1"]);
  });
  it("matches cidrs", () => {
    const list = parseCidrs(
      "10.0.0.0/8,203.0.113.7,192.168.1.0/24,2001:db8::1",
    );
    expect(ipAllowed("10.20.30.40", list)).toBe(true);
    expect(ipAllowed("203.0.113.7", list)).toBe(true);
    expect(ipAllowed("203.0.113.8", list)).toBe(false);
    expect(ipAllowed("192.168.1.255", list)).toBe(true);
    expect(ipAllowed("192.168.2.1", list)).toBe(false);
    expect(ipAllowed("::ffff:10.1.1.1", list)).toBe(true);
    expect(ipAllowed("2001:DB8::1", list)).toBe(true);
    expect(ipAllowed(null, list)).toBe(false);
    expect(ipAllowed(null, [])).toBe(true);
    expect(ipAllowed("1.1.1.1", parseCidrs("0.0.0.0/0"))).toBe(true);
  });
});

describe("rate limit", () => {
  it("blocks after limit within window and resets", () => {
    resetRateLimits();
    for (let i = 0; i < 3; i++) expect(hit("k", 3, 1000, 0).allowed).toBe(true);
    const blocked = hit("k", 3, 1000, 500);
    expect(blocked).toEqual({ allowed: false, retryAfterSeconds: 1 });
    expect(hit("k", 3, 1000, 1001).allowed).toBe(true);
  });
});

describe("session timeout", () => {
  const limits = sessionLimits({
    SESSION_IDLE_MINUTES: "30",
    SESSION_MAX_HOURS: "12",
  });
  it("idle and absolute limits", () => {
    const now = 100 * 3_600_000;
    expect(
      sessionExpired(
        String(now - 29 * 60_000),
        String(now - 3_600_000),
        now,
        limits,
      ),
    ).toBeNull();
    expect(
      sessionExpired(
        String(now - 31 * 60_000),
        String(now - 3_600_000),
        now,
        limits,
      ),
    ).toBe("idle");
    expect(
      sessionExpired(String(now), String(now - 13 * 3_600_000), now, limits),
    ).toBe("max");
    expect(sessionExpired(undefined, undefined, now, limits)).toBeNull();
  });
  it("falls back to defaults on bad env", () => {
    expect(sessionLimits({ SESSION_IDLE_MINUTES: "x" }).idleMs).toBe(
      30 * 60_000,
    );
  });
});

describe("session liveness check", () => {
  it("기록이 없거나 1분이 지났으면 다시 확인한다", () => {
    const now = 10_000_000;
    expect(sessionCheckDue(undefined, now)).toBe(true);
    expect(sessionCheckDue("garbage", now)).toBe(true);
    expect(sessionCheckDue(String(now - 1000), now)).toBe(false);
    expect(sessionCheckDue(String(now - SESSION_CHECK_INTERVAL_MS), now)).toBe(
      true,
    );
    expect(sessionCheckDue(String(now + 60_000), now)).toBe(true); // 미래 시각은 위조로 본다
  });
});
