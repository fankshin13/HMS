import { describe, expect, it } from "vitest";
import {
  MAX_LOGO_BYTES,
  byteaToDataUrl,
  detectLogoType,
  previewLines,
  reportSettingsSchema,
  validateLogo,
} from "./model";

const PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0]);
const JPEG = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0]);

describe("reportSettingsSchema", () => {
  it("trims and accepts blank values", () => {
    expect(
      reportSettingsSchema.parse({
        companyName: "  교촌에프앤비 ",
        classification: "",
      }),
    ).toEqual({ companyName: "교촌에프앤비", classification: "" });
  });
  it("rejects control characters and long values", () => {
    expect(
      reportSettingsSchema.safeParse({
        companyName: "A\nB",
        classification: "",
      }).success,
    ).toBe(false);
    expect(
      reportSettingsSchema.safeParse({
        companyName: "가".repeat(101),
        classification: "",
      }).success,
    ).toBe(false);
  });
});

describe("logo validation", () => {
  it("detects type from content", () => {
    expect(detectLogoType(PNG)).toBe("image/png");
    expect(detectLogoType(JPEG)).toBe("image/jpeg");
    expect(detectLogoType(new TextEncoder().encode("<svg/>"))).toBeNull();
  });
  it("rejects empty, oversized and unknown files", () => {
    expect(validateLogo(new Uint8Array()).ok).toBe(false);
    const big = new Uint8Array(MAX_LOGO_BYTES + 1);
    big.set(PNG);
    expect(validateLogo(big).ok).toBe(false);
    expect(validateLogo(PNG)).toEqual({ ok: true, type: "image/png" });
  });
});

describe("byteaToDataUrl", () => {
  it("converts PostgREST hex bytea", () => {
    expect(byteaToDataUrl("\\x89504e47", "image/png")).toBe(
      "data:image/png;base64,iVBORw==",
    );
  });
  it("rejects bad input and unexpected types", () => {
    expect(byteaToDataUrl(null, "image/png")).toBeNull();
    expect(byteaToDataUrl("\\xzz", "image/png")).toBeNull();
    expect(byteaToDataUrl("\\x89", "image/svg+xml")).toBeNull();
  });
});

describe("previewLines", () => {
  it("falls back to workspace name and omits empty classification", () => {
    expect(previewLines("", "", "HMS R&D센터").footer).toBe(
      "HMS R&D센터 · 3 / 27",
    );
    expect(previewLines("교촌에프앤비", "대외비", "HMS").footer).toBe(
      "교촌에프앤비 · 대외비 · 3 / 27",
    );
  });
});
