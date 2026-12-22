import { describe, expect, it } from "vitest";
import {
  createWebInputSchema,
  detectImageType,
  findingInputSchema,
  isImagePathFor,
  normalizeWebUrl,
  webErrorMessage,
} from "./web";

const T = "11111111-1111-4111-8111-111111111111";
const R = "22222222-2222-4222-8222-222222222222";
const IMG = "33333333-3333-4333-8333-333333333333";

describe("normalizeWebUrl", () => {
  it("strips scheme, query, fragment and trailing slash; lowercases the host only", () => {
    expect(normalizeWebUrl(" HTTPS://WWW.Example.com/Admin/?a=1#x ")).toBe(
      "www.example.com/Admin",
    );
    expect(normalizeWebUrl("example.com:8443")).toBe("example.com:8443");
    expect(normalizeWebUrl("한글도메인.kr/메뉴")).toBe("한글도메인.kr/메뉴");
  });
  it("rejects bad hosts and paths", () => {
    expect(normalizeWebUrl("")).toBeNull();
    expect(normalizeWebUrl("-bad.com")).toBeNull();
    expect(normalizeWebUrl("example.com/a b")).toBeNull();
    expect(normalizeWebUrl(`example.com/${"a".repeat(260)}`)).toBeNull();
  });
});

describe("findingInputSchema", () => {
  const base = {
    resultId: R,
    status: "vulnerable",
    summary: "검색창에 스크립트 삽입 가능",
    steps: [
      { description: "검색창에 입력", image_path: `${T}/${R}/${IMG}.png` },
    ],
  };
  it("accepts a vulnerable finding with a summary and steps", () => {
    const parsed = findingInputSchema.parse(base);
    expect(parsed.uris).toBe("");
    expect(parsed.steps).toHaveLength(1);
  });
  it("requires a summary only for vulnerable items", () => {
    expect(
      findingInputSchema.safeParse({ ...base, summary: " " }).success,
    ).toBe(false);
    expect(
      findingInputSchema.safeParse({ resultId: R, status: "good" }).success,
    ).toBe(true);
  });
  it("rejects bad image paths and too many steps", () => {
    expect(
      findingInputSchema.safeParse({
        ...base,
        steps: [{ description: "x", image_path: "../etc/passwd" }],
      }).success,
    ).toBe(false);
    expect(
      findingInputSchema.safeParse({
        ...base,
        steps: Array.from({ length: 31 }, () => ({
          description: "x",
          image_path: null,
        })),
      }).success,
    ).toBe(false);
  });
});

describe("createWebInputSchema", () => {
  it("needs 1 to 200 targets in total", () => {
    expect(
      createWebInputSchema.safeParse({
        title: "웹 점검",
        assetIds: [],
        newUrls: [],
      }).success,
    ).toBe(false);
    expect(
      createWebInputSchema.safeParse({
        title: "웹 점검",
        assetIds: [R],
        newUrls: [{ url: "www.example.com" }],
      }).success,
    ).toBe(true);
  });
});

describe("isImagePathFor", () => {
  it("only accepts paths under the tenant and run", () => {
    expect(isImagePathFor(`${T}/${R}/${IMG}.jpg`, T, R)).toBe(true);
    expect(isImagePathFor(`${T}/${IMG}/${IMG}.jpg`, T, R)).toBe(false);
    expect(isImagePathFor(`${T}/${R}/${IMG}.gif`, T, R)).toBe(false);
  });
});

describe("detectImageType", () => {
  it("detects PNG and JPEG by content", () => {
    expect(
      detectImageType(
        new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0]),
      ),
    ).toBe("image/png");
    expect(detectImageType(new Uint8Array([0xff, 0xd8, 0xff, 0xe0]))).toBe(
      "image/jpeg",
    );
    expect(detectImageType(new TextEncoder().encode("<svg>"))).toBeNull();
  });
});

describe("webErrorMessage", () => {
  it("maps DB codes to screen text", () => {
    expect(
      webErrorMessage("22023", "내용 요약이 없는 취약 항목이 3건 있습니다"),
    ).toContain("3건");
    expect(
      webErrorMessage("22023", "판정하지 않은(미점검) 항목이 40건 있습니다"),
    ).toContain("미점검) 항목이 40건");
    expect(webErrorMessage("23505")).toContain("다른 종류");
    expect(
      webErrorMessage(
        "HMT01",
        "설정된 자산 티어 한도(50대)를 초과하여 진단을 생성할 수 없습니다. 요청 자산: 51대",
      ),
    ).toBe(
      "설정된 자산 티어 한도(50대)를 초과하여 진단을 생성할 수 없습니다. 요청 자산: 51대. 소유자에게 티어 상향을 요청하세요.",
    );
    expect(
      webErrorMessage("55000", "점검을 완료한 차수의 판정은 '판정 변경'으로"),
    ).toContain("판정 변경");
    expect(webErrorMessage(undefined)).toContain("다시 시도");
  });
});
