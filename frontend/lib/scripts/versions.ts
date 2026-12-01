/** 점검 스크립트 버전 비교(1.2.0 < 1.2.1 < 1.10.0). 화면·서버 공용 순수 함수. */

export type LatestVersions = Partial<Record<"linux" | "windows", string>>;

export function compareVersions(a: string, b: string): number {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff < 0 ? -1 : 1;
  }
  return 0;
}

export type VersionState = "current" | "outdated" | "unknown";

/** 최신 공식 버전과 비교. 버전이 없거나(예전 형식) 최신보다 낮으면 다시 실행을 권한다. */
export function versionState(
  version: string | null | undefined,
  os: "linux" | "windows" | null | undefined,
  latest: LatestVersions,
): VersionState {
  if (!version) return "unknown";
  const newest = os ? latest[os] : undefined;
  if (!newest) return "current";
  return compareVersions(version, newest) < 0 ? "outdated" : "current";
}

export function versionLabel(
  version: string | null | undefined,
  os: "linux" | "windows" | null | undefined,
  latest: LatestVersions,
): string {
  const state = versionState(version, os, latest);
  const newest = os ? latest[os] : undefined;
  if (state === "unknown") return "버전 정보 없음";
  if (state === "outdated") return `${version} (구버전, 최신 ${newest})`;
  return version ?? "";
}
