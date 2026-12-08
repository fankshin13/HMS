import { describe, expect, it } from "vitest";
import { type MergeAsset, mergeRequestSchema, sameIpGroups } from "./merge";

const a = (
  id: string,
  hostname: string,
  ip: string | null,
  extra: Partial<MergeAsset> = {},
): MergeAsset => ({
  id,
  hostname,
  osType: "linux",
  ip,
  label: null,
  lastAssessedAt: null,
  registered: false,
  ...extra,
});

describe("자산 합치기", () => {
  it("같은 종류·같은 IP 묶음만, 등록된 자산을 앞에", () => {
    const groups = sameIpGroups([
      a("1", "backup", "10.0.0.7", { lastAssessedAt: "2026-12-01T00:00:00Z" }),
      a("2", "backup2", "10.0.0.7", { registered: true }),
      a("3", "web", "10.0.0.8"),
      a("4", "win", "10.0.0.7", { osType: "windows" }),
      a("5", "none", null),
    ]);
    expect(groups.map((g) => g.map((x) => x.hostname))).toEqual([
      ["backup2", "backup"],
    ]);
  });

  it("같은 자산끼리는 합칠 수 없다", () => {
    const id = "00000000-0000-4000-8000-000000000001";
    expect(
      mergeRequestSchema.safeParse({ sourceId: id, targetId: id }).success,
    ).toBe(false);
  });
});
