import { describe, expect, it } from "vitest";
import { compareVersions, versionLabel, versionState } from "./versions";

const latest = { linux: "1.3.1", windows: "1.2.1" };

describe("스크립트 버전", () => {
  it("숫자 단위로 비교", () => {
    expect(compareVersions("1.2.0", "1.2.1")).toBe(-1);
    expect(compareVersions("1.10.0", "1.9.9")).toBe(1);
    expect(compareVersions("1.3", "1.3.0")).toBe(0);
  });

  it("최신·구버전·정보 없음", () => {
    expect(versionState("1.2.1", "windows", latest)).toBe("current");
    expect(versionState("1.2.0", "windows", latest)).toBe("outdated");
    expect(versionState("1.3.1", "linux", latest)).toBe("current");
    expect(versionState(null, "linux", latest)).toBe("unknown");
    expect(versionState("9.9.9", null, latest)).toBe("current");
  });

  it("표시 문구", () => {
    expect(versionLabel("1.2.0", "windows", latest)).toBe(
      "1.2.0 (구버전, 최신 1.2.1)",
    );
    expect(versionLabel(undefined, "linux", latest)).toBe("버전 정보 없음");
    expect(versionLabel("1.3.1", "linux", latest)).toBe("1.3.1");
  });
});
