import { describe, expect, it } from "vitest";
import { messengerKey, messengerNameSchema } from "./model";

describe("messengerKey", () => {
  it("keeps only lowercase letters, digits and Hangul", () => {
    expect(messengerKey(" Company Messenger_3.5 ")).toBe("companymessenger35");
    expect(messengerKey("MS-Teams")).toBe("msteams");
    expect(messengerKey("카카오 워크")).toBe("카카오워크");
  });
});

describe("messengerNameSchema", () => {
  it("accepts names with at least three comparable characters", () => {
    expect(messengerNameSchema.parse("  Teams ")).toBe("Teams");
    expect(messengerNameSchema.safeParse("ab").success).toBe(false);
    expect(messengerNameSchema.safeParse("!!!").success).toBe(false);
    expect(messengerNameSchema.safeParse("a\nbcd").success).toBe(false);
    expect(messengerNameSchema.safeParse("x".repeat(61)).success).toBe(false);
  });
});
