import { describe, expect, it } from "vitest";
import {
  bulkResultSchema,
  llmSettingsSchema,
  summaryErrorMessage,
} from "./model";

const base = {
  mode: "commercial",
  commercialModel: "claude-opus-5-6",
  isolatedEndpoint: "",
  isolatedModel: "",
  sendEvidence: false,
  dailyLimit: "300",
};

describe("llmSettingsSchema", () => {
  it("accepts commercial settings and coerces the daily limit", () => {
    const parsed = llmSettingsSchema.parse(base);
    expect(parsed.dailyLimit).toBe(300);
    expect(parsed.mode).toBe("commercial");
  });

  it("requires endpoint and model for the isolated mode", () => {
    expect(
      llmSettingsSchema.safeParse({ ...base, mode: "isolated" }).success,
    ).toBe(false);
    expect(
      llmSettingsSchema.safeParse({
        ...base,
        mode: "isolated",
        isolatedEndpoint: " https://llm.internal.example.com:8443/v1 ",
        isolatedModel: "qwen2.5-72b",
      }).success,
    ).toBe(true);
  });

  it("rejects unknown models, bad endpoints and limits out of range", () => {
    for (const patch of [
      { commercialModel: "gpt-x" },
      { isolatedEndpoint: "ftp://x" },
      { isolatedEndpoint: "https://a.example.com/v1?q=1" },
      { isolatedModel: "bad model" },
      { dailyLimit: "0" },
      { dailyLimit: "5001" },
      { mode: "on" },
    ]) {
      expect(llmSettingsSchema.safeParse({ ...base, ...patch }).success).toBe(
        false,
      );
    }
  });
});

describe("summary helpers", () => {
  it("maps RPC error codes to Korean messages", () => {
    expect(summaryErrorMessage("55000")).toContain("꺼져");
    expect(summaryErrorMessage("54000")).toContain("한도");
    expect(summaryErrorMessage("42501")).toContain("권한");
    expect(summaryErrorMessage(undefined)).toContain("다시 시도");
  });

  it("parses the bulk request result", () => {
    expect(bulkResultSchema.parse({ queued: 2, over_limit: 1 })).toEqual({
      queued: 2,
      over_limit: 1,
    });
    expect(bulkResultSchema.safeParse({ queued: -1 }).success).toBe(false);
  });
});
